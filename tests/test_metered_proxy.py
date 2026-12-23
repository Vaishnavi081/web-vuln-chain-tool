from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import ssl
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest
import requests

from config.scope import (
    RequestBudgetExhausted,
    ResponseLimitExceeded,
    ScopeContract,
    scoped_session,
)
from benchmarking.phase12_operational_coverage import assess


class _CountServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address):
        self.request_count = 0
        super().__init__(address, _CountHandler)


class _CountHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.request_count += 1
        body = b"metered-response"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def _https_server(tmp_path):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Meter Test CA")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                       critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
            ca_key.public_key()), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "target-ca.pem"
    cert_path = tmp_path / "target.pem"
    key_path = tmp_path / "target.key"
    ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    server = _CountServer(("127.0.0.1", 0))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server, ca_path


@pytest.fixture
def servers(tmp_path):
    http_server = _CountServer(("127.0.0.1", 0))
    https_server, target_ca = _https_server(tmp_path)
    workers = [Thread(target=server.serve_forever, daemon=True)
               for server in (http_server, https_server)]
    for worker in workers:
        worker.start()
    try:
        yield http_server, https_server, target_ca
    finally:
        for server in (http_server, https_server):
            server.shutdown()
            server.server_close()
        for worker in workers:
            worker.join(timeout=2)


def _scope(http_server, https_server, target_ca, *, budget=4, **limits):
    return ScopeContract(
        allowed_origins=frozenset({
            f"http://127.0.0.1:{http_server.server_port}",
            f"https://127.0.0.1:{https_server.server_port}",
        }),
        max_total_http_requests=budget,
        requests_per_second=100,
        target_ca_bundle=target_ca,
        **limits,
    )


def test_http_and_https_scanner_requests_share_one_exact_budget(servers):
    http_server, https_server, target_ca = servers
    scope = _scope(http_server, https_server, target_ca, budget=2)
    try:
        proxy = scope.scanner_proxy_url("katana")
        http_url = f"http://127.0.0.1:{http_server.server_port}/one"
        https_url = f"https://127.0.0.1:{https_server.server_port}/two"
        first = requests.get(http_url, proxies={"http": proxy}, timeout=3)
        second = requests.get(https_url, proxies={"https": proxy},
                              verify=scope._scanner_proxies["katana"].ca_path, timeout=3)
        third = requests.get(http_url, proxies={"http": proxy}, timeout=3)

        assert first.status_code == 200
        assert second.status_code == 200, second.text
        assert third.status_code == 429
        assert http_server.request_count == 1
        assert https_server.request_count == 1
        summary = scope.summary()
        assert summary["total_http_requests"] == 2
        assert summary["scanner_request_counts"]["katana"] == 2
        assert summary["budget_exhausted"] is True
    finally:
        scope.close_scanner_proxies()


def test_python_validator_and_scanner_share_budget(servers):
    http_server, https_server, target_ca = servers
    scope = _scope(http_server, https_server, target_ca, budget=1)
    try:
        proxy = scope.scanner_proxy_url("ffuf")
        response = requests.get(
            f"http://127.0.0.1:{http_server.server_port}/scanner?secret=redact-me",
            proxies={"http": proxy}, timeout=3,
        )
        assert response.status_code == 200

        session = scoped_session(scope, "validator")
        try:
            with pytest.raises(RequestBudgetExhausted):
                session.get(f"http://127.0.0.1:{http_server.server_port}/validator", timeout=3)
        finally:
            session.close()

        assert http_server.request_count == 1
        assert scope.summary()["total_http_requests"] == 1
        summary = scope.summary()
        assert summary["request_ledger_status"] == "complete"
        ledger = summary["request_ledger_events"]
        request_ids = {event["request_id"] for event in ledger}
        assert len(request_ids) == 2
        assert {event["actor"] for event in ledger} == {"scanner:ffuf", "python"}
        assert any(event["event"] == "request_completed" and event["bytes_in"] > 0
                   for event in ledger)
        assert all("secret=redact-me" not in event["url_or_route"] for event in ledger)
        for request_id in request_ids:
            phases = {event["event"] for event in ledger if event["request_id"] == request_id}
            assert "request_attempted" in phases
            if "request_dispatched" in phases:
                assert {"request_dispatched", "request_completed"}.issubset(phases)
            else:
                attempted = next(event for event in ledger
                                 if event["request_id"] == request_id
                                 and event["event"] == "request_attempted")
                assert attempted["outcome"] == "budget_stop"
    finally:
        scope.close_scanner_proxies()


def test_scanner_scope_denial_is_ledgered_before_dispatch(servers):
    http_server, https_server, target_ca = servers
    scope = _scope(
        http_server, https_server, target_ca, denied_paths=("/blocked",),
    )
    try:
        proxy = scope.scanner_proxy_url("katana")
        response = requests.get(
            f"http://127.0.0.1:{http_server.server_port}/blocked",
            proxies={"http": proxy}, timeout=3,
        )
        assert response.status_code == 403
        assert http_server.request_count == 0
        summary = scope.summary()
        assert summary["total_http_requests"] == 0
        assert summary["request_ledger_status"] == "complete"
        assert [event["lifecycle"] for event in summary["request_ledger_events"]] == ["attempted"]
        assert summary["request_ledger_events"][0]["outcome"] == "scope_denied"
    finally:
        scope.close_scanner_proxies()


def test_validator_response_bytes_are_bounded(servers):
    http_server, https_server, target_ca = servers
    scope = _scope(
        http_server, https_server, target_ca,
        max_response_bytes=8, max_total_response_bytes=32,
    )
    session = scoped_session(scope, "validator")
    try:
        with pytest.raises(ResponseLimitExceeded):
            session.get(f"http://127.0.0.1:{http_server.server_port}/large", timeout=3)
        assert http_server.request_count == 1
        assert scope.summary()["total_response_bytes"] > 8
    finally:
        session.close()


def test_scanner_subprocess_inherits_meter_and_is_stopped_at_budget(servers):
    http_server, https_server, target_ca = servers
    scope = _scope(http_server, https_server, target_ca, budget=1)
    script = (
        "import requests; "
        f"url='http://127.0.0.1:{http_server.server_port}/scan'; "
        "requests.get(url, timeout=3); requests.get(url, timeout=3)"
    )
    try:
        with pytest.raises(RequestBudgetExhausted):
            scope.run_scanner_process(
                [".venv/bin/python", "-c", script],
                scanner="katana", target=f"http://127.0.0.1:{http_server.server_port}/",
                timeout=5,
            )
        assert http_server.request_count == 1
        assert scope.summary()["scanner_request_counts"]["katana"] == 1
        assert scope.summary()["total_http_requests"] == 1
        summary = scope.summary()
        assert summary["request_ledger_status"] == "complete"
        assert any(event.get("scanner_child_pid")
                   for event in summary["request_ledger_events"])
        assessment = assess({
            "run_id": summary["run_id"],
            "target_fingerprint": summary["target_fingerprint"],
            "family": "mass_assignment_to_admin",
            "scope_summary": summary,
            "ledger_events": summary["request_ledger_events"],
            "outcome": {"reason_code": "ABS_BUDGET", "primary_stage": "validation"},
        })
        assert assessment["event_ledger_status"] == "reconciled_reported_dispatches"
        assert assessment["event_lifecycle_counts"] == {
            "attempted": 2, "dispatched": 1, "completed": 1, "in_flight": 0,
        }
    finally:
        scope.close_scanner_proxies()


def test_scanner_args_route_every_supported_tool_through_meter(servers):
    http_server, https_server, target_ca = servers
    scope = _scope(http_server, https_server, target_ca)
    expected = {"katana": "-proxy", "ffuf": "-x", "nuclei": "-p"}
    try:
        for scanner, flag in expected.items():
            args = scope.scanner_args(scanner, f"http://127.0.0.1:{http_server.server_port}/")
            assert flag in args
            assert args[args.index(flag) + 1].startswith("http://127.0.0.1:")
        arjun_args = scope.scanner_args("arjun", f"http://127.0.0.1:{http_server.server_port}/")
        assert "--disable-redirects" in arjun_args
        environment = scope.scanner_proxy_environment("arjun")
        assert environment["HTTP_PROXY"].startswith("http://127.0.0.1:")
        assert environment["HTTPS_PROXY"] == environment["HTTP_PROXY"]
    finally:
        scope.close_scanner_proxies()
