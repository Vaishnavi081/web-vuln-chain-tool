"""Small request-aware HTTP proxy used to account for scanner traffic.

HTTPS is intercepted only inside the local scanner-to-meter connection. The
proxy validates the target certificate on its own upstream request, checks the
scope contract, and charges every HTTP request to the same budget used by the
Python validator.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import hashlib
import os
from pathlib import Path
import ssl
import tempfile
import threading
from urllib.parse import urlsplit

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from requests.exceptions import RequestException

from config.scope import (
    RequestBudgetExhausted,
    ResponseLimitExceeded,
    ScannerRequestBudgetExhausted,
    ScopeViolation,
    _origin,
    scoped_session,
)


_MAX_REQUEST_BODY = 16 * 1024 * 1024
_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
    "expect",
}


class _MeterServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, meter: "MeteredRequestProxy"):
        self.meter = meter
        super().__init__(address, _MeterHandler)


class _MeterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "WebChainMeter/1"
    sys_version = ""

    def log_message(self, *_args):
        pass

    def do_CONNECT(self):
        host, port = self._parse_connect_authority(self.path)
        if not host:
            self.send_error(400, "Invalid CONNECT authority")
            return
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        origin_url = f"https://{authority}/"
        try:
            self.server.meter.scope.check_url(origin_url)
            context = self.server.meter.tls_context(host)
        except (ScopeViolation, ValueError):
            self.send_error(403, "Target is outside the configured scope")
            return

        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        try:
            self.connection = context.wrap_socket(self.connection, server_side=True)
            self.rfile = self.connection.makefile("rb", self.rbufsize)
            self.wfile = self.connection.makefile("wb", self.wbufsize)
            self._connect_origin = _origin(origin_url)
            self.close_connection = False
            while not self.close_connection:
                self.handle_one_request()
        except (OSError, ssl.SSLError):
            self.close_connection = True

    @staticmethod
    def _parse_connect_authority(value: str) -> tuple[str | None, int]:
        try:
            if value.startswith("["):
                end = value.index("]")
                host = value[1:end]
                port = int(value[end + 2:]) if value[end + 1:end + 2] == ":" else 443
            else:
                host, separator, raw_port = value.rpartition(":")
                if not separator:
                    return value, 443
                port = int(raw_port)
            if not host or not 1 <= port <= 65535:
                return None, 0
            return host, port
        except (ValueError, IndexError):
            return None, 0

    def do_GET(self):
        self._forward()

    def do_HEAD(self):
        self._forward()

    def do_POST(self):
        self._forward()

    def do_PUT(self):
        self._forward()

    def do_PATCH(self):
        self._forward()

    def do_DELETE(self):
        self._forward()

    def do_OPTIONS(self):
        self._forward()

    def do_TRACE(self):
        self._forward()

    def _target_url(self) -> str:
        parsed = urlsplit(self.path)
        if parsed.scheme:
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Unsupported proxy URL")
            return self.path
        origin = getattr(self, "_connect_origin", None)
        if origin:
            return origin.rstrip("/") + (self.path if self.path.startswith("/") else "/" + self.path)
        host = self.headers.get("Host")
        if not host:
            raise ValueError("Proxy request has no target host")
        return "http://" + host + (self.path if self.path.startswith("/") else "/" + self.path)

    def _read_body(self) -> bytes:
        transfer_encoding = str(self.headers.get("Transfer-Encoding", "")).casefold()
        if "chunked" in transfer_encoding:
            body = bytearray()
            while True:
                line = self.rfile.readline(8192)
                if not line:
                    raise ValueError("Incomplete chunked request body")
                try:
                    size = int(line.split(b";", 1)[0].strip(), 16)
                except ValueError as exc:
                    raise ValueError("Invalid chunk size") from exc
                if size == 0:
                    while self.rfile.readline(8192) not in (b"\r\n", b"\n", b""):
                        pass
                    break
                if len(body) + size > _MAX_REQUEST_BODY:
                    raise OverflowError("Request body exceeds proxy limit")
                chunk = self.rfile.read(size)
                if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                    raise ValueError("Incomplete chunked request body")
                body.extend(chunk)
            return bytes(body)

        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            size = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if size < 0 or size > _MAX_REQUEST_BODY:
            raise OverflowError("Request body exceeds proxy limit")
        body = self.rfile.read(size)
        if len(body) != size:
            raise ValueError("Incomplete request body")
        return body

    def _forward(self):
        try:
            target_url = self._target_url()
            self.server.meter.scope.check_url(target_url)
            if str(self.headers.get("Expect", "")).casefold() == "100-continue":
                self.send_response_only(100)
                self.end_headers()
                self.wfile.flush()
            body = self._read_body()
        except OverflowError:
            self.send_error(413, "Request body exceeds proxy limit")
            return
        except (ValueError, ScopeViolation):
            self.send_error(403, "Target is outside the configured scope")
            return

        headers = {
            name: value for name, value in self.headers.items()
            if name.casefold() not in _HOP_HEADERS and name.casefold() != "host"
        }
        session = None
        try:
            session = scoped_session(self.server.meter.scope, self.server.meter.component)
            # The proxy must make the upstream request directly. Inheriting a
            # workstation proxy here could bypass this scope and create a loop.
            session.trust_env = False
            upstream_verify = (str(self.server.meter.scope.target_ca_bundle)
                               if self.server.meter.scope.target_ca_bundle is not None else True)
            response = session.request(
                self.command, target_url, headers=headers, data=body or None,
                allow_redirects=False, stream=True, timeout=(5, 30), verify=upstream_verify,
            )
        except ScannerRequestBudgetExhausted:
            self._send_small_error(429, "Scanner request budget exhausted")
            return
        except RequestBudgetExhausted:
            self.server.meter.scope.mark_budget_exhausted()
            self._send_small_error(429, "Total request budget exhausted")
            return
        except ScopeViolation:
            self._send_small_error(403, "Request blocked by scope policy")
            return
        except RequestException as exc:
            self._send_small_error(502, f"Upstream request failed ({type(exc).__name__})")
            return
        finally:
            # scoped_session.request() can fail before producing a response.
            # Close on this path too, so scanner retries do not leak pools.
            if session is not None and "response" not in locals():
                session.close()

        try:
            self.send_response(response.status_code, response.reason)
            bodyless = self.command == "HEAD" or response.status_code in {204, 304}
            upstream_length = response.headers.get("Content-Length")
            for name, value in response.headers.items():
                lowered = name.casefold()
                if lowered in _HOP_HEADERS or lowered in {"server", "date", "content-length"}:
                    continue
                self.send_header(name, value)
            if bodyless:
                if upstream_length is not None:
                    self.send_header("Content-Length", upstream_length)
                else:
                    self.send_header("Content-Length", "0")
            elif upstream_length is not None:
                self.send_header("Content-Length", upstream_length)
            elif self.request_version == "HTTP/1.1":
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.close_connection = True
            if self.headers.get("Connection", "").casefold() == "close":
                self.close_connection = True
            self.end_headers()
            if bodyless:
                return
            if upstream_length is not None or self.request_version != "HTTP/1.1":
                for chunk in response.raw.stream(64 * 1024, decode_content=False):
                    if chunk:
                        self.wfile.write(chunk)
            else:
                for chunk in response.raw.stream(64 * 1024, decode_content=False):
                    if chunk:
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                        self.wfile.write(chunk)
                        self.wfile.write(b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError, ResponseLimitExceeded):
            self.close_connection = True
        finally:
            response.close()
            session.close()

    def _send_small_error(self, status: int, message: str):
        body = (message + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            self.close_connection = True


class MeteredRequestProxy:
    """Local forwarding proxy that charges scanner HTTP requests to a scope."""

    def __init__(self, scope, component: str):
        self.scope = scope
        self.component = component
        self._temporary = tempfile.TemporaryDirectory(prefix="web-chain-meter-")
        self._directory = Path(self._temporary.name)
        self._ca_key = ec.generate_private_key(ec.SECP256R1())
        self._ca_certificate = self._make_ca_certificate()
        self._ca_path = self._directory / "meter-ca.pem"
        self._ca_path.write_bytes(self._ca_certificate.public_bytes(serialization.Encoding.PEM))
        os.chmod(self._ca_path, 0o600)
        self._cert_lock = threading.Lock()
        self._contexts: dict[str, ssl.SSLContext] = {}
        self._server = _MeterServer(("127.0.0.1", 0), self)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        name=f"request-meter-{component}", daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    @property
    def ca_path(self) -> Path:
        return self._ca_path

    def _make_ca_certificate(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Web Chain Run Meter")])
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                self._ca_key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ), critical=True)
            .sign(self._ca_key, hashes.SHA256())
        )

    def tls_context(self, hostname: str) -> ssl.SSLContext:
        normalized = hostname.casefold()
        with self._cert_lock:
            context = self._contexts.get(normalized)
            if context is not None:
                return context
            private_key = ec.generate_private_key(ec.SECP256R1())
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname[:64])])
            try:
                address = ipaddress.ip_address(hostname)
                alternative_name = x509.IPAddress(address)
            except ValueError:
                alternative_name = x509.DNSName(hostname.encode("idna").decode("ascii"))
            certificate = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self._ca_certificate.subject)
                .public_key(private_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([alternative_name]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self._ca_key.public_key()), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                    private_key.public_key()), critical=False)
                .add_extension(x509.ExtendedKeyUsage([
                    x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                ]), critical=False)
                .sign(self._ca_key, hashes.SHA256())
            )
            file_stem = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            cert_path = self._directory / f"{file_stem}.pem"
            key_path = self._directory / f"{file_stem}.key"
            cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(private_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
            os.chmod(key_path, 0o600)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(str(cert_path), str(key_path))
            self._contexts[normalized] = context
            return context

    def environment(self) -> dict[str, str]:
        return {
            "HTTP_PROXY": self.url,
            "HTTPS_PROXY": self.url,
            "http_proxy": self.url,
            "https_proxy": self.url,
            "NO_PROXY": "",
            "no_proxy": "",
            "SSL_CERT_FILE": str(self._ca_path),
            "REQUESTS_CA_BUNDLE": str(self._ca_path),
            "CURL_CA_BUNDLE": str(self._ca_path),
        }

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        self._temporary.cleanup()
