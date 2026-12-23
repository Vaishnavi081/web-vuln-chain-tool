import os
import json
from contextlib import nullcontext
import pytest

from recon import recon_pipeline


class _DummyResponse:
    status_code = 200

    def __init__(self, *args, **kwargs):
        self.headers = {}
        self.content = b""


@pytest.mark.parametrize("error", [recon_pipeline.requests.exceptions.SSLError,
                                   recon_pipeline.requests.exceptions.ConnectTimeout])
def test_failed_https_stops_before_dispatch(monkeypatch, tmp_path, error):
    seen = []
    def fail(url, **kwargs):
        seen.append((url, kwargs))
        raise error("private diagnostic")

    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, url, **kwargs: fail(url, **kwargs))
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline, "run_nuclei", lambda *a, **kw: pytest.fail("unexpected dispatch"))
    with pytest.raises(RuntimeError, match="HTTPS preflight failed") as exc:
        recon_pipeline.run_recon("https://fixture.invalid", ["nuclei"], ["Cookie: private"])
    assert "private" not in str(exc.value)
    assert len(seen) == 1 and seen[0][0] == "https://fixture.invalid"
    assert seen[0][1]["verify"] is True and seen[0][1]["allow_redirects"] is False


@pytest.mark.parametrize("location", ["http://fixture.invalid/", "//other.invalid/", "/login",
                                      "https://fixture.invalid:444/"])
def test_preflight_redirect(monkeypatch, location):
    response = _DummyResponse()
    response.status_code = 302
    response.headers["Location"] = location
    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, *a, **kw: response)
    url = "https://fixture.invalid"
    if location == "/login":
        assert recon_pipeline.ensure_reachable_url(url) == url
    else:
        with pytest.raises(RuntimeError, match="outside the requested origin"):
            recon_pipeline.ensure_reachable_url(url)


def test_run_recon_uses_run_scoped_outputs_without_removing_old_files(monkeypatch, tmp_path):
    stale_path = tmp_path / "nuclei_raw.jsonl"
    stale_path.write_text('{"old": true}\n')

    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline, "NUCLEI_OUTPUT", str(stale_path))
    monkeypatch.setattr(recon_pipeline, "FFUF_OUTPUT", str(tmp_path / "ffuf_raw.json"))
    monkeypatch.setattr(recon_pipeline, "KATANA_OUTPUT", str(tmp_path / "katana_raw.jsonl"))
    monkeypatch.setattr(recon_pipeline, "ARJUN_OUTPUT", str(tmp_path / "arjun_raw.json"))
    monkeypatch.setattr(recon_pipeline, "ENABLED_SCANNERS", ["nuclei"])
    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, *args, **kwargs: _DummyResponse())

    def fake_nuclei(target_url, output_path, headers=None, **kwargs):
        from pathlib import Path
        output = Path(output_path)
        output.write_text('{"matched-at": "http://example.com/ok"}\n')
        return str(output)

    monkeypatch.setattr(recon_pipeline, "run_nuclei", fake_nuclei)

    result = recon_pipeline.run_recon(
        "http://example.com", enabled_scanners=["nuclei"], headers={}, run_id="shared-run-id",
    )

    assert result["effective_url"] == "http://example.com"
    assert result["run_id"] == "shared-run-id"
    assert result["nuclei"].startswith(result["run_dir"])
    assert result["scanner_status"]["nuclei"] == "completed"
    assert stale_path.exists()
    assert os.path.isfile(result["nuclei"])


def test_run_recon_concurrent_execution(monkeypatch, tmp_path):
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, *args, **kwargs: _DummyResponse())

    monkeypatch.setattr(recon_pipeline, "run_nuclei", lambda *a, **kw: None)
    monkeypatch.setattr(recon_pipeline, "run_ffuf", lambda *a, **kw: None)
    monkeypatch.setattr(recon_pipeline, "run_katana", lambda *a, **kw: None)
    monkeypatch.setattr(recon_pipeline, "run_arjun", lambda *a, **kw: None)

    res = recon_pipeline.run_recon(
        "http://example.com",
        enabled_scanners=["nuclei", "ffuf", "katana", "arjun"],
    )

    assert res["effective_url"] == "http://example.com"
    assert set(res["scanner_status"].values()) == {"unavailable"}
    assert res["scanner_route_coverage"]["arjun"]["targets_submitted"] == ["http://example.com/"]


def test_run_recon_keeps_parallel_runs_isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline.requests, "get", lambda *a, **kw: _DummyResponse())
    monkeypatch.setattr(recon_pipeline, "run_nuclei", lambda target, output_path, **kw: output_path)
    first = recon_pipeline.run_recon("http://example.com", ["nuclei"])
    second = recon_pipeline.run_recon("http://example.com", ["nuclei"])
    assert first["run_id"] != second["run_id"]
    assert first["run_dir"] != second["run_dir"]
    assert first["nuclei"] != second["nuclei"]


def test_route_queue_hands_discovered_routes_across_scanners(monkeypatch, tmp_path):
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline.requests.Session, "get",
                        lambda self, *args, **kwargs: _DummyResponse())
    observed = {}

    def fake_katana(target, output_path, **kwargs):
        from pathlib import Path
        Path(output_path).write_text(json.dumps({
            "request": {"endpoint": "http://example.com/api/items", "method": "GET"},
            "response": {
                "status_code": 200,
                "headers": {"content-type": "text/html"},
                "body": "<script src='/assets/app.js'></script>"
                        "<link rel='stylesheet' href='/assets/site.css'>",
            },
        }) + "\n")
        return output_path

    def fake_ffuf(target, output_path, **kwargs):
        from pathlib import Path
        Path(output_path).write_text(json.dumps({"results": [
            {"url": "http://example.com/login?token=private", "status": 200,
             "length": 42, "words": 3, "lines": 1, "content-type": "application/json"},
            {"url": "http://example.com/assets/logo.png", "status": 200,
             "length": 320, "words": 10, "lines": 1, "content-type": "image/png"},
        ]}))
        return output_path

    def fake_nuclei(target, output_path, *, target_urls, **kwargs):
        observed["nuclei"] = target_urls
        from pathlib import Path
        Path(output_path).write_text(json.dumps({
            "matched-at": "http://example.com/api/check?debug=true",
            "template-id": "fixture-template", "info": {"name": "fixture", "severity": "medium"},
        }) + "\n")
        return output_path

    def fake_arjun(target, output_path, *, target_urls, **kwargs):
        observed["arjun"] = target_urls
        from pathlib import Path
        Path(output_path).write_text("{}")
        return output_path

    monkeypatch.setattr(recon_pipeline, "run_katana", fake_katana)
    monkeypatch.setattr(recon_pipeline, "run_ffuf", fake_ffuf)
    monkeypatch.setattr(recon_pipeline, "run_nuclei", fake_nuclei)
    monkeypatch.setattr(recon_pipeline, "run_arjun", fake_arjun)

    result = recon_pipeline.run_recon(
        "http://example.com/", ["katana", "ffuf", "nuclei", "arjun"],
    )

    queue = [item["url"] for item in result["route_queue"]]
    assert queue == ["http://example.com/", "http://example.com/api/check",
                     "http://example.com/api/items", "http://example.com/assets/app.js",
                     "http://example.com/assets/logo.png", "http://example.com/assets/site.css",
                     "http://example.com/login"]
    assert "http://example.com/api/check" not in observed["nuclei"]
    assert observed["nuclei"] == [
        "http://example.com/", "http://example.com/api/items",
        "http://example.com/assets/app.js", "http://example.com/assets/logo.png",
        "http://example.com/assets/site.css", "http://example.com/login",
    ]
    assert observed["arjun"] == ["http://example.com/", "http://example.com/api/check",
                                  "http://example.com/api/items", "http://example.com/login"]
    assert result["scanner_route_coverage"]["nuclei"]["process_status"] == "completed"
    assert result["scanner_route_coverage"]["arjun"]["process_status"] == "completed"
    assert result["scanner_route_coverage"]["arjun"]["targets_skipped_as_static_resource"] == [
        "http://example.com/assets/app.js", "http://example.com/assets/logo.png",
        "http://example.com/assets/site.css",
    ]
    assert "token=private" not in " ".join(observed["nuclei"] + observed["arjun"])


def test_route_queue_skips_routes_at_shared_budget_boundary(monkeypatch, tmp_path):
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline.requests.Session, "get",
                        lambda self, *args, **kwargs: _DummyResponse())
    scope = recon_pipeline.ScopeContract.for_target("http://example.com/")
    scope.max_total_http_requests = 4
    scope.validation_reserve_requests = 1
    # The mocked HTTP session does not pass through the request meter.
    scope._request_count = 1
    captured = {}

    def fake_katana(target, output_path, **kwargs):
        from pathlib import Path
        Path(output_path).write_text(json.dumps({"request": {
            "endpoint": "http://example.com/api/items", "method": "GET"}}) + "\n")
        return output_path

    def fake_ffuf(target, output_path, **kwargs):
        from pathlib import Path
        Path(output_path).write_text(json.dumps({"results": [{
            "url": "http://example.com/login", "status": 401,
            "length": 42, "words": 3, "lines": 1,
        }]}))
        return output_path

    def fake_nuclei(target, output_path, *, target_urls, scope, **kwargs):
        captured["nuclei"] = target_urls
        # Simulate Nuclei consuming the scanner portion of the shared budget.
        scope._request_count = scope.max_total_http_requests - scope.validation_reserve_requests
        from pathlib import Path
        Path(output_path).write_text("")
        return output_path

    def fake_arjun(target, output_path, *, target_urls, **kwargs):
        captured["arjun"] = target_urls
        return None

    monkeypatch.setattr(recon_pipeline, "run_katana", fake_katana)
    monkeypatch.setattr(recon_pipeline, "run_ffuf", fake_ffuf)
    monkeypatch.setattr(recon_pipeline, "run_nuclei", fake_nuclei)
    monkeypatch.setattr(recon_pipeline, "run_arjun", fake_arjun)

    result = recon_pipeline.run_recon(
        "http://example.com/", ["katana", "ffuf", "nuclei", "arjun"], scope=scope,
    )

    assert len(captured["nuclei"]) == 2
    assert result["scanner_route_coverage"]["nuclei"]["targets_skipped_due_to_budget"] == [
        "http://example.com/login"]
    assert "arjun" not in captured
    assert result["scanner_route_coverage"]["arjun"]["targets_skipped_due_to_budget"] == [
        "http://example.com/", "http://example.com/api/items", "http://example.com/login"]
    assert result["scanner_status"]["arjun"] == "skipped_due_to_budget"


def test_spa_fallback_routes_require_response_different_from_target_shell(monkeypatch):
    scope = recon_pipeline.ScopeContract.for_target("http://example.com/")

    class Response:
        def __init__(self, status, content_type, body):
            self.status_code = status
            self.headers = {"Content-Type": content_type}
            self.content = body

    class Session:
        def get(self, url, **kwargs):
            if url == "http://example.com/":
                return Response(200, "text/html; charset=utf-8", b"app shell")
            if url.endswith("/shell"):
                return Response(200, "text/html", b"app shell")
            if url.endswith("/api/items"):
                return Response(200, "application/json", b'{"items":[]}')
            if url.endswith("/flaky"):
                raise recon_pipeline.requests.Timeout("fixture timeout")
            return Response(404, "text/html", b"not found")

    monkeypatch.setattr(recon_pipeline, "scoped_session",
                        lambda *args, **kwargs: nullcontext(Session()))
    verified, report = recon_pipeline._verify_spa_routes(
        ["http://example.com/shell", "http://example.com/api/items",
         "http://example.com/missing", "http://example.com/flaky"],
        "http://example.com/", None, scope,
    )

    assert [item["value"] for item in verified] == ["http://example.com/api/items"]
    assert {item["url"]: item["status"] for item in report} == {
        "http://example.com/shell": "same_as_target_shell",
        "http://example.com/api/items": "verified_response",
        "http://example.com/missing": "not_found",
        "http://example.com/flaky": "pending_verification",
    }


def test_single_html_ffuf_route_is_checked_before_scanner_handoff():
    scope = recon_pipeline.ScopeContract.for_target("http://example.com/")
    queue, pending = recon_pipeline._build_route_queue("http://example.com/", [{
        "type": "hidden_endpoint", "value": "http://example.com/unseen",
        "source": "ffuf", "response_context": {"status": 200, "media_type": "text/html"},
    }], scope)

    assert [item["url"] for item in queue] == ["http://example.com/"]
    assert pending == ["http://example.com/unseen"]


def test_route_queue_retains_evidence_provenance_without_numeric_confidence():
    scope = recon_pipeline.ScopeContract.for_target("http://example.com/")
    queue, _ = recon_pipeline._build_route_queue("http://example.com/", [{
        "type": "discovered_endpoint", "value": "http://example.com/api/items?key=redacted",
        "source": "katana_js_route", "detail": {"method": "GET"},
    }], scope)

    discovered = next(item for item in queue if item["url"].endswith("/api/items"))
    assert discovered["sources"] == ["katana_js_route"]
    assert discovered["methods"] == ["GET"]
    assert discovered["evidence"] == ["route_reference"]
    assert "confidence_score" not in discovered


def test_arjun_route_filter_uses_observed_resource_type_not_route_name():
    assert recon_pipeline._is_static_resource_route({
        "reference_kinds": ["script"], "media_types": [],
    })
    assert recon_pipeline._is_static_resource_route({
        "reference_kinds": [], "media_types": ["image/png"],
    })
    assert not recon_pipeline._is_static_resource_route({
        "reference_kinds": ["script_request"], "media_types": ["application/json"],
    })
    assert not recon_pipeline._is_static_resource_route({
        "reference_kinds": [], "media_types": [],
    })
    assert not recon_pipeline._is_static_resource_route({
        "reference_kinds": ["stylesheet", "form"], "media_types": ["text/css"],
    })

