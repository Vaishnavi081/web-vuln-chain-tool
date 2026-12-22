"""Test suite for the normalizer module.
Run with: pytest tests/ from the project root."""

import json
import os
import tempfile
from normalize.normalizer import (
    normalize_nuclei,
    normalize_ffuf,
    normalize,
    deduplicate,
    _classify_nuclei_finding,
    response_context,
)


# ── Helper: create temp files with test data ────────────────────────

def _write_jsonl(data: list[dict]) -> str:
    """Write a list of dicts as JSONL to a temp file, return the path."""
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
    for item in data:
        f.write(json.dumps(item) + "\n")
    f.close()
    return f.name


def _write_json(data: dict) -> str:
    """Write a dict as JSON to a temp file, return the path."""
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
    json.dump(data, f)
    f.close()
    return f.name


# ── Deduplication ───────────────────────────────────────────────────

def test_deduplicate_removes_exact_duplicates():
    findings = [
        {"type": "endpoint", "value": "/admin", "source": "ffuf"},
        {"type": "endpoint", "value": "/admin", "source": "ffuf"},
        {"type": "token_leak", "value": "abc123", "source": "nuclei"},
    ]
    result = deduplicate(findings)
    assert len(result) == 2


def test_deduplicate_keeps_different_types_same_value():
    findings = [
        {"type": "hidden_endpoint", "value": "/x", "source": "ffuf"},
        {"type": "token_leak", "value": "/x", "source": "nuclei"},
    ]
    result = deduplicate(findings)
    assert len(result) == 2


def test_deduplicate_empty_list():
    assert deduplicate([]) == []


# ── Nuclei classification ──────────────────────────────────────────

def test_classify_token_leak_by_tag():
    record = {"info": {"tags": ["jwt", "cve"], "name": "Something"}}
    assert _classify_nuclei_finding(record) == "token_leak"


def test_classify_token_leak_by_name():
    record = {"info": {"tags": [], "name": "JWT Token Exposure"}}
    assert _classify_nuclei_finding(record) == "token_leak"


def test_classify_hidden_endpoint_by_tag():
    record = {"info": {"tags": ["admin", "panel"], "name": "Admin Panel"}}
    assert _classify_nuclei_finding(record) == "hidden_endpoint"


def test_classify_default_access_control():
    record = {"info": {"tags": ["sqli"], "name": "SQL Injection"}}
    assert _classify_nuclei_finding(record) == "access_control"


def test_classify_tags_as_string():
    """Nuclei sometimes returns tags as a comma-separated string."""
    record = {"info": {"tags": "jwt,exposure", "name": "Token"}}
    assert _classify_nuclei_finding(record) == "token_leak"


# ── Nuclei normalizer ──────────────────────────────────────────────

def test_normalize_nuclei_basic():
    data = [
        {
            "matched-at": "http://localhost:3000/rest/admin",
            "info": {"name": "Admin Panel", "severity": "high", "tags": ["admin"]},
        },
        {
            "matched-at": "http://localhost:3000/login",
            "info": {"name": "Login Page", "severity": "info", "tags": []},
        },
    ]
    path = _write_jsonl(data)
    try:
        result = normalize_nuclei(path)
        assert len(result) == 2
        assert result[0]["source"] == "nuclei"
        assert result[0]["severity"] == "high"
        assert result[0]["type"] == "hidden_endpoint"
    finally:
        os.unlink(path)


def test_normalize_nuclei_missing_file():
    """Should return empty list, not crash."""
    result = normalize_nuclei("/nonexistent/file.jsonl")
    assert result == []


# ── ffuf normalizer ─────────────────────────────────────────────────

def test_normalize_ffuf_basic():
    data = {"results": [
        {"url": "http://localhost:3000/admin", "status": 200, "length": 1234},
        {"url": "http://localhost:3000/secret", "status": 403, "length": 50},
    ]}
    path = _write_json(data)
    try:
        result = normalize_ffuf(path)
        assert len(result) == 2
        assert result[0]["source"] == "ffuf"
        assert result[0]["type"] == "hidden_endpoint"  # 200
        assert result[1]["type"] == "hidden_endpoint"   # 403 is a denied route
    finally:
        os.unlink(path)


def test_normalize_ffuf_empty_results():
    data = {"results": []}
    path = _write_json(data)
    try:
        result = normalize_ffuf(path)
        assert result == []
    finally:
        os.unlink(path)


def test_normalize_ffuf_missing_file():
    result = normalize_ffuf("/nonexistent/file.json")
    assert result == []


def test_normalize_ffuf_empty_or_corrupt_file(tmp_path):
    empty_file = tmp_path / "empty.json"
    empty_file.write_text("")
    assert normalize_ffuf(str(empty_file)) == []

    corrupt_file = tmp_path / "corrupt.json"
    corrupt_file.write_text("{bad json: true,")
    assert normalize_ffuf(str(corrupt_file)) == []


def test_ffuf_spa_fallback_group_requires_html_200_response_signature():
    from normalize.normalizer import ffuf_records

    raw = {"results": [
        *[{"url": f"https://target.test/unknown-{index}", "status": 200,
           "content-type": "text/html; charset=utf-8", "length": 9984,
           "words": 474, "lines": 34} for index in range(3)],
        *[{"url": f"https://target.test/protected-{index}", "status": 401,
           "content-type": "text/html", "length": 972, "words": 150,
           "lines": 50} for index in range(6)],
        *[{"url": f"https://target.test/json-{index}", "status": 200,
           "content-type": "application/json", "length": 26411,
           "words": 856, "lines": 1} for index in range(3)],
    ]}

    findings = ffuf_records(raw)
    groups = [item for item in findings if item.get("spa_fallback")]
    assert len(groups) == 1
    assert groups[0]["spa_fallback_routes"] == [
        "https://target.test/unknown-0",
        "https://target.test/unknown-1",
        "https://target.test/unknown-2",
    ]
    assert all(item["type"] == "hidden_endpoint" for item in findings if not item.get("spa_fallback"))
    assert sum("protected-" in item["value"] for item in findings) == 6
    assert sum("json-" in item["value"] for item in findings) == 3


# ── Full normalize pipeline ─────────────────────────────────────────

def test_normalize_full_pipeline():
    nuclei_data = [
        {
            "matched-at": "http://localhost:3000/admin",
            "info": {"name": "Admin Panel", "severity": "high", "tags": ["admin"]},
        },
    ]
    ffuf_data = {"results": [
        {"url": "http://localhost:3000/admin", "status": 200, "length": 500},
        {"url": "http://localhost:3000/api/config", "status": 200, "length": 100},
    ]}
    nuclei_path = _write_jsonl(nuclei_data)
    ffuf_path = _write_json(ffuf_data)
    try:
        result = normalize(nuclei_path, ffuf_path)
        # Should have 3 total (admin from nuclei, admin from ffuf, api/config from ffuf)
        # but admin appears twice with the same type → deduplicated
        assert len(result) >= 2
    finally:
        os.unlink(nuclei_path)
        os.unlink(ffuf_path)


def test_normalize_katana():
    from normalize.normalizer import normalize_katana
    katana_data = [
        {"request": {"endpoint": "http://localhost:8080/api/users", "method": "GET"}},
        {"endpoint": "http://localhost:8080/vulnerabilities/fi/", "method": "POST"},
    ]
    path = _write_jsonl(katana_data)
    try:
        results = normalize_katana(path)
        assert len(results) == 2
        assert results[0]["source"] == "katana"
        assert results[0]["type"] == "endpoint"
        assert results[0]["value"] == "http://localhost:8080/api/users"
    finally:
        os.unlink(path)


def test_normalize_katana_extracts_multipart_form_signal():
    from normalize.normalizer import normalize_katana
    katana_data = [{
        "request": {"endpoint": "http://localhost:8080/", "method": "GET"},
        "response": {"status_code": 200, "headers": {"Content-Type": "text/html"},
                     "body": '<form action="upload.php" method="post" enctype="multipart/form-data">'
                             '<input type="file" name="image"></form>'},
    }]
    path = _write_jsonl(katana_data)
    try:
        results = normalize_katana(path)
        upload = next(item for item in results if item["type"] == "discovered_endpoint")
        assert upload["value"] == "http://localhost:8080/upload.php"
        assert upload["detail"]["reference_kind"] == "form"
        assert upload["detail"]["enctype"] == "multipart/form-data"
        assert upload["detail"]["file_input_names"] == ["image"]
    finally:
        os.unlink(path)


def test_normalize_katana_reports_redacted_credentials_and_stack_js_contract():
    from normalize.normalizer import normalize
    body = """
      <!-- Email: guest@example.test Password: guest -->
      <script>
        const credentials = { email: email.value, password: password.value };
        fetch('/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
                         body: JSON.stringify(credentials)});
      </script>
    """
    katana_data = [{
        "request": {"endpoint": "http://localhost:8080/", "method": "GET"},
        "response": {"status_code": 200,
                     "headers": {"Content-Type": "text/html", "X-Powered-By": "Express"},
                     "body": body},
    }]
    path = _write_jsonl(katana_data)
    try:
        results = normalize(katana_path=path)
        credential = next(item for item in results if item["type"] == "credential_exposure")
        login = next(item for item in results
                     if item["type"] == "discovered_endpoint"
                     and item["detail"]["reference_kind"] == "script_request")
        root = next(item for item in results if item["type"] == "endpoint")
        assert credential["primary_class"] == "exposure"
        assert credential["detail"]["values_redacted"] is True
        assert credential["candidate_families"] == []
        assert any("human analyst" in text for text in credential["suggested_manual_tests"])
        assert login["detail"]["method"] == "POST"
        assert login["detail"]["content_type"] == "application/json"
        assert login["detail"]["body_shape"] == "json"
        assert login["detail"]["body_fields"] == ["email", "password"]
        assert root["response_context"]["technology"].casefold() == "express"
        assert "guest@example.test" not in repr(results) and "Password: guest" not in repr(results)
    finally:
        os.unlink(path)


def test_normalize_katana_records_bounded_code_surface_markers():
    from normalize.normalizer import normalize_katana
    katana_data = [{
        "request": {"endpoint": "http://localhost:8080/", "method": "GET"},
        "response": {
            "status_code": 200,
            "headers": {"Server": "Werkzeug/3.1.8", "Content-Type": "text/html"},
            "body": '<!-- python flask eval -->'
                    '<form method="post" action="/execute">'
                    '<textarea name="code"></textarea></form>',
        },
    }]
    path = _write_jsonl(katana_data)
    try:
        results = normalize_katana(path)
        root = next(item for item in results if item["type"] == "endpoint")
        execute = next(item for item in results if item["value"].endswith("/execute"))
        assert root["response_context"]["technology"] == "Werkzeug"
        assert "python" in root["detail"]["surface_markers"]
        assert execute["detail"]["input_names"] == ["code"]
        assert "execute" in execute["detail"]["surface_markers"]
        assert "response_context" not in execute
        assert execute["discovery_context"]["source_status"] == 200
    finally:
        os.unlink(path)


def test_katana_labels_routes_extracted_from_javascript_bundles():
    from normalize.normalizer import katana_records
    results = katana_records([{
        "request": {"endpoint": "http://localhost:3000/main.js", "method": "GET"},
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "application/javascript; charset=UTF-8"},
            "body": "this.http.post(this.hostServer+`/rest/user/login`,credentials)",
        },
    }])
    login = next(item for item in results if item["value"].endswith("/rest/user/login"))
    assert login["type"] == "discovered_endpoint"
    assert login["source"] == "katana_js_route"
    assert login["detail"]["method"] == "POST"
    assert login["detail"]["reference_kind"] == "script_request"


def test_normalize_arjun():
    from normalize.normalizer import normalize_arjun
    arjun_data = {
        "http://localhost:8080/vulnerabilities/fi/": ["page", "file"],
        "http://localhost:8080/login.php": ["redirect"],
    }
    path = _write_json(arjun_data)
    try:
        results = normalize_arjun(path)
        assert len(results) == 3
        assert results[0]["source"] == "arjun"
        assert results[0]["type"] == "parameter"
        assert "http://localhost:8080/vulnerabilities/fi/?page=" in [r["value"] for r in results]
    finally:
        os.unlink(path)


def test_normalize_with_all_scanners():
    from normalize.normalizer import normalize
    k_path = _write_jsonl([{"endpoint": "http://localhost/crawled"}])
    a_path = _write_json({"http://localhost/search": ["q"]})
    try:
        results = normalize(katana_path=k_path, arjun_path=a_path)
        assert len(results) == 2
        sources = {r["source"] for r in results}
        assert sources == {"katana", "arjun"}
    finally:
        os.unlink(k_path)
        os.unlink(a_path)


def test_deduplicate_prefers_more_specific_record():
    findings = [
        {"type": "hidden_endpoint", "value": "/admin", "source": "ffuf", "severity": "info", "detail": "status=200"},
        {"type": "hidden_endpoint", "value": "/admin", "source": "nuclei", "severity": "high", "detail": "High-risk admin endpoint discovered"},
    ]
    result = deduplicate(findings)
    assert len(result) == 1
    assert result[0]["severity"] == "high"
    assert result[0]["source"] == "nuclei"


def test_named_matchers_and_distinct_response_contexts_survive(tmp_path):
    base = {"template-id": "header-check", "matched-at": "http://local.test/items",
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: secret\r\n\r\nprivate body"}
    rows = [dict(base, **{"matcher-name": name}) for name in ("policy-a", "policy-a", "policy-b")]
    rows.append(dict(rows[0], response="HTTP/1.1 403 Forbidden"))
    path = tmp_path / "scan.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in rows))
    result = normalize(nuclei_path=str(path))
    assert len(result) == 3
    assert result[0]["response_context"] == {
        "status": 200, "media_type": "application/json",
        "header_names": ["content-type", "set-cookie"],
    }
    assert result[-1]["response_context"] == {"status": 403}
    assert "secret" not in repr(result) and "private body" not in repr(result)


def test_response_context_keeps_json_keys_without_response_values():
    context = response_context({"response": {
        "status_code": 200,
        "headers": {"Content-Type": "application/json", "Set-Cookie": "session=private"},
        "body": '{"role":"customer","token":"private-token-value"}',
    }})
    assert context["header_names"] == ["content-type", "set-cookie"]
    assert context["json_top_level_keys"] == ["role", "token"]
    assert "private-token-value" not in repr(context)
    assert "session=private" not in repr(context)

