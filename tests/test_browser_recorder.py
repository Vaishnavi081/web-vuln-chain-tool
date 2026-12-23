from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import threading
import time
from urllib.parse import parse_qsl

import pytest

from fixtures.browser_workflow_demo import BrowserWorkflowServer
from web_chain_cli.browser_recorder import BrowserTransactionRecorder
from web_chain_cli.passive_har_discovery import analyze_har_inputs


class FakePage:
    def __init__(self):
        self.handlers = {}

    def on(self, name, callback):
        self.handlers[name] = callback

    def evaluate(self, _script):
        return [{"url": "http://127.0.0.1:4101/help", "method": "GET", "source": "anchor"}]


class FakeRequest:
    def __init__(self, method, url, *, headers=None, post_data=None, resource_type="fetch"):
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.post_data = post_data
        self.resource_type = resource_type


class FakeResponse:
    def __init__(self, request, status, body, headers=None):
        self.request = request
        self.status = status
        self.status_text = "OK" if status < 400 else "Error"
        self.headers = {"content-type": "application/json", **(headers or {})}
        self._body = json.dumps(body, separators=(",", ":")).encode()

    def body(self):
        return self._body


def _fake_transaction(recorder):
    page = FakePage()
    recorder.attach(page)
    page.handlers["domcontentloaded"]()
    request_handler = page.handlers["request"]
    response_handler = page.handlers["response"]
    finished_handler = page.handlers["requestfinished"]
    token = "session-token-that-must-not-be-written"
    login = FakeRequest(
        "POST", "http://127.0.0.1:4101/api/session",
        headers={"content-type": "application/json"},
        post_data=json.dumps({"account": "private-account-name", "password": "private-password-value"}),
    )
    request_handler(login)
    response_handler(FakeResponse(login, 200, {
        "session": {"access_token": token, "subject": {"id": "SUBJECT-4107"}},
    }, {"set-cookie": f"browser_demo={token}; HttpOnly"}))
    finished_handler(login)

    create = FakeRequest(
        "POST", "http://127.0.0.1:4101/api/archives",
        headers={"content-type": "application/json", "authorization": f"Bearer {token}"},
        post_data='{"label":"private archive label"}',
    )
    request_handler(create)
    reference = "ARC-AB12CD34EF"
    response_handler(FakeResponse(create, 201, {
        "archive": {"ref": reference, "label": "private archive label", "submittedBy": "SUBJECT-4107"},
    }))
    finished_handler(create)

    time.sleep(0.02)
    read = FakeRequest(
        "GET", f"http://127.0.0.1:4101/api/archive?archiveRef={reference}",
        headers={"authorization": f"Bearer {token}"},
    )
    request_handler(read)
    response_handler(FakeResponse(read, 200, {
        "archive": {"ref": reference, "label": "private archive label", "submittedBy": "SUBJECT-4107"},
    }))
    finished_handler(read)


def test_browser_capture_is_sanitized_and_consumed_by_unchanged_analyzer(tmp_path):
    recorder = BrowserTransactionRecorder(
        "http://127.0.0.1:4101/", principal_ref="operator-a", session_ref="browser-session-a"
    )
    _fake_transaction(recorder)

    output = tmp_path / "browser-workflow.har"
    manifest = recorder.write(output)
    payload = output.read_text(encoding="utf-8")
    document = json.loads(payload)
    capture = document["log"]["_web_chain_capture"]
    entries = document["log"]["entries"]

    assert manifest["artifact_sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert manifest["browser_dispatched_request_count"] == 3
    assert manifest["observed_response_count"] == 3
    assert manifest["completed_request_count"] == 3
    assert capture["source"] == "operator_browser_session"
    assert capture["principal_ref"] == "operator-a"
    assert capture["session_ref"] == "browser-session-a"
    assert capture["route_hints"] == [{
        "hint_id": "hint-0001", "method": "GET", "route": "/help", "source": "anchor",
        "request_dispatched": False, "response_observed": False,
    }]
    assert all(item["_web_chain"]["request_dispatched"] for item in entries)
    assert all(item["_web_chain"]["response_observed"] for item in entries)
    assert all(item["_web_chain"]["request_complete_observed"] for item in entries)
    assert all(item["time"] >= 0 for item in entries)
    assert all(item["_web_chain"]["principal_ref"] == "operator-a" for item in entries)
    assert all(item["_web_chain"]["session_ref"] == "browser-session-a" for item in entries)
    for secret in (
        "session-token-that-must-not-be-written", "private-account-name",
        "private-password-value", "private archive label", "ARC-AB12CD34EF", "SUBJECT-4107",
    ):
        assert secret not in payload
    request_body = entries[0]["request"]["postData"]["text"]
    assert "[redacted]" in request_body

    # This is the normal analyzer path used by --har. No reasoning code or
    # relationship threshold is changed for the recorder experiment.
    report = analyze_har_inputs([output], "http://127.0.0.1:4101/")
    assert report["profile_used"] is False
    assert report["validation_requests_dispatched"] == 0
    assert report["artifacts"][0]["operation_count"] == 3
    assert report["artifacts"][0]["diagnostics"]["dependency_count"] == 1
    assert len(report["artifacts"][0]["interaction_links"]) == 1
    assert report["artifacts"][0]["principal_context_evidence"]


def test_recorder_rejects_existing_artifact_and_invalid_context(tmp_path):
    with pytest.raises(ValueError, match="principal-ref"):
        BrowserTransactionRecorder("http://127.0.0.1:4101/", "operator value")
    output = tmp_path / "capture.har"
    output.write_text("existing")
    recorder = BrowserTransactionRecorder("http://127.0.0.1:4101/", "operator-a")
    with pytest.raises(FileExistsError, match="new paths"):
        recorder.write(output)


def test_sensitive_query_values_are_redacted_and_other_values_are_opaque():
    recorder = BrowserTransactionRecorder("http://127.0.0.1:4101/", "operator-a")
    safe_url = recorder._safe_url(
        "http://127.0.0.1:4101/api/archive?archiveRef=ARC-AB12CD34EF&access_token=raw-secret-token"
    )
    query = dict(parse_qsl(safe_url.split("?", 1)[1]))
    assert query["access_token"] == "[redacted]"
    assert query["archiveRef"].startswith("v")
    assert "ARC-AB12CD34EF" not in safe_url
    assert "raw-secret-token" not in safe_url
    encoded_path = recorder._safe_url("http://127.0.0.1:4101/api/archive/ARC%2DAB12CD34EF")
    assert "ARC%2DAB12CD34EF" not in encoded_path
    assert encoded_path.rstrip("/").split("/")[-1].startswith("v")
    unsafe_referer = recorder._safe_url("http://operator:private-password@127.0.0.1:4101/path")
    assert "private-password" not in unsafe_referer


def test_pseudonymization_preserves_the_frozen_reference_shape_gate():
    recorder = BrowserTransactionRecorder("http://127.0.0.1:4101/", "operator-a")
    safe = recorder._sanitize_json({
        "small_count": 12, "numeric_id": 12345, "short_query_text": "12345",
        "large_numeric_id": 123456, "matching_query_text": "123456",
        "password": "strong-password-value-12345", "access_token": "t",
    })
    assert safe["small_count"] == "[opaque]"
    assert safe["numeric_id"].startswith("v")
    assert safe["short_query_text"] == "[opaque]"
    assert safe["large_numeric_id"] == safe["matching_query_text"]
    assert safe["password"] == "[redacted]"
    assert safe["access_token"].startswith("v")


def test_local_browser_application_serves_a_workflow_page():
    server = BrowserWorkflowServer(("127.0.0.1", 0))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        import urllib.request

        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=2) as response:
            page = response.read().decode()
        assert "Create archive" in page
        assert "Read archive" in page
        assert "archiveRef=" in page
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_real_browser_workflow_is_captured_and_replayed(tmp_path):
    """Run only when a Playwright-compatible local browser can launch."""
    from playwright.sync_api import Error, sync_playwright

    server = BrowserWorkflowServer(("127.0.0.1", 0))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with sync_playwright() as playwright:
            try:
                browser = playwright.chromium.launch(headless=True, channel="chrome")
            except Error as exc:
                pytest.skip(f"Local Chrome could not launch in this environment: {type(exc).__name__}")
            try:
                page = browser.new_page()
                recorder = BrowserTransactionRecorder(
                    f"http://127.0.0.1:{server.server_port}/", "operator-a", "browser-session-a"
                )
                recorder.attach(page)
                page.goto(f"http://127.0.0.1:{server.server_port}/", wait_until="domcontentloaded")
                page.locator("#login").click()
                page.get_by_text("session established").wait_for()
                page.locator("#create").click()
                page.get_by_text("archive created").wait_for()
                page.locator("#read").click()
                page.wait_for_function("document.querySelector('#result').textContent.startsWith('ARC-')")
                time.sleep(0.02)
                output = tmp_path / "real-browser-workflow.har"
                manifest = recorder.write(output)
                report = analyze_har_inputs([output], f"http://127.0.0.1:{server.server_port}/")
                document = json.loads(output.read_text(encoding="utf-8"))
                entries = document["log"]["entries"]
                raw_capture = output.read_text(encoding="utf-8")
                assert manifest["browser_dispatched_request_count"] >= 4
                assert manifest["observed_response_count"] >= 4
                assert manifest["completed_request_count"] == manifest["browser_dispatched_request_count"]
                assert [entry["_web_chain"]["sequence"] for entry in entries] == list(range(1, len(entries) + 1))
                assert [entry["response"]["status"] for entry in entries] == [200, 200, 201, 200]
                assert all(entry["time"] >= 0 for entry in entries)
                assert any(item["name"] == "archiveRef" for entry in entries
                           for item in entry["request"].get("queryString", []))
                assert document["log"]["_web_chain_capture"]["route_hints"][0]["request_dispatched"] is False
                assert "capture-secret-value" not in raw_capture
                assert all(token not in raw_capture for token in server.sessions)
                assert report["artifacts"][0]["operation_count"] >= 3
                assert report["artifacts"][0]["diagnostics"]["dependency_count"] == 1
                assert len(report["artifacts"][0]["interaction_links"]) == 1
                assert len(report["artifacts"][0]["principal_context_evidence"]) == 1
                assert report["validation_requests_dispatched"] == 0
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
