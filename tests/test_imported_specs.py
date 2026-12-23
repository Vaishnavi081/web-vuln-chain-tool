import json

import pytest

from normalize.imported_specs import import_har, import_openapi
from main import build_parser


def test_openapi_import_keeps_routes_and_parameter_names_only(tmp_path):
    spec = tmp_path / "api.json"
    spec.write_text(json.dumps({
        "openapi": "3.0.0",
        "servers": [{"url": "https://different.example"}],
        "paths": {
            "/api/items/{itemId}": {
                "get": {"parameters": [{"name": "expand", "in": "query"}]},
                "patch": {"requestBody": {"content": {"application/json": {
                    "schema": {"properties": {"title": {}, "role": {}}}
                }}}},
            }
        },
    }))

    findings, stats = import_openapi(spec, "http://user:password@127.0.0.1:3000")

    assert stats == {"operations_seen": 2, "routes_imported": 2}
    assert {item["value"] for item in findings} == {
        "http://127.0.0.1:3000/api/items/{itemId}"
    }
    assert findings[0]["source"] == "openapi"
    assert all(item["detail"]["artifact_route_hint"] for item in findings)
    assert "different.example" not in json.dumps(findings)


def test_openapi_import_keeps_structured_operation_contract_without_values(tmp_path):
    spec = tmp_path / "annotated-api.json"
    spec.write_text(json.dumps({
        "openapi": "3.0.0",
        "paths": {"/identity/new": {"post": {
            "x-web-chain-role": "registration",
            "x-web-chain-field-semantics": {"permission": "privilege", "handle": "identity"},
            "requestBody": {"content": {"application/json": {
                "schema": {"required": ["handle", "passphrase"],
                           "properties": {"handle": {}, "passphrase": {}, "permission": {}}},
            }}},
            "responses": {"201": {"content": {"application/json": {
                "schema": {"properties": {"account": {"properties": {
                    "principal": {}, "permission": {},
                }}}},
            }}}},
        }}},
    }))

    findings, _stats = import_openapi(spec, "https://target.example")

    detail = findings[0]["detail"]
    assert detail["operation_role"] == "registration"
    assert detail["field_semantics"] == {"handle": "identity", "permission": "privilege"}
    assert detail["required_fields"] == ["handle", "passphrase"]
    assert detail["response_json_paths"] == [
        "account", "account.permission", "account.principal",
    ]


def test_har_import_filters_other_origins_and_discards_values(tmp_path):
    artifact = tmp_path / "traffic.har"
    artifact.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "http://127.0.0.1:3000/api/users?token=secret",
                      "queryString": [{"name": "token", "value": "do-not-save"}],
                      "headers": [{"name": "Authorization", "value": "Bearer secret"}]},
         "response": {"status": 200, "content": {"text": "private user body"}}},
        {"request": {"method": "POST", "url": "http://outside.example/api/data"},
         "response": {"status": 200}},
    ]}}))

    findings, stats = import_har(artifact, "http://127.0.0.1:3000")

    assert stats == {"same_origin_entries_imported": 1, "entries_skipped_for_origin": 1}
    assert findings[0]["value"] == "http://127.0.0.1:3000/api/users"
    assert findings[0]["finding_id"] == "HAR-0000"
    assert findings[0]["response_context"] == {"status": 200}
    serialized = json.dumps(findings)
    for secret in ("secret", "do-not-save", "Authorization", "private user body", "outside.example"):
        assert secret not in serialized


def test_har_requires_exact_target_origin(tmp_path):
    artifact = tmp_path / "traffic.har"
    artifact.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://target.example/api"},
         "response": {"status": 200}}
    ]}}))
    findings, stats = import_har(artifact, "http://target.example")
    assert findings == []
    assert stats["entries_skipped_for_origin"] == 1


def test_har_reference_preserves_original_entry_index_after_origin_filter(tmp_path):
    artifact = tmp_path / "indexed.har"
    artifact.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://outside.example/ignored"},
         "response": {"status": 200}},
        {"request": {"method": "GET", "url": "https://target.example/kept"},
         "response": {"status": 200}},
    ]}}))

    findings, _stats = import_har(artifact, "https://target.example")

    assert len(findings) == 1
    assert findings[0]["finding_id"] == "HAR-0001"


def test_har_normalizes_default_ports_and_trailing_dot_hostnames(tmp_path):
    artifact = tmp_path / "equivalent-origins.har"
    artifact.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://target.example/items"},
         "response": {"status": 200}},
        {"request": {"method": "GET", "url": "https://TARGET.EXAMPLE.:443/items/123456"},
         "response": {"status": 200}},
    ]}}))

    findings, stats = import_har(artifact, "https://target.example:443")

    assert stats == {"same_origin_entries_imported": 2, "entries_skipped_for_origin": 0}
    assert {item["value"] for item in findings} == {
        "https://target.example/items",
        "https://target.example/items/123456",
    }
    assert [item["observed_origin"] for item in findings] == [
        "https://target.example", "https://TARGET.EXAMPLE.:443",
    ]


def test_har_observed_origin_preserves_authority_but_removes_userinfo(tmp_path):
    artifact = tmp_path / "userinfo.har"
    artifact.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET",
                      "url": "https://user:password@TARGET.EXAMPLE.:443/items"},
         "response": {"status": 200}},
    ]}}))

    findings, _stats = import_har(artifact, "https://target.example")

    assert findings[0]["observed_origin"] == "https://TARGET.EXAMPLE.:443"
    assert "user" not in json.dumps(findings)
    assert "password" not in json.dumps(findings)


def test_importers_drop_encoded_path_traversal_route_hints(tmp_path):
    artifact = tmp_path / "spec.json"
    artifact.write_text(json.dumps({"paths": {
        "/api/%2e%2e/admin": {"get": {}},
        "/api/items/{item_id}": {"get": {}},
    }}))
    findings, stats = import_openapi(artifact, "http://127.0.0.1:3000")
    assert stats["operations_seen"] == 2
    assert stats["routes_imported"] == 1
    assert findings[0]["value"].endswith("/api/items/{item_id}")


@pytest.mark.parametrize("target", ["file:///tmp/no", "not-a-url"])
def test_import_rejects_non_http_target(tmp_path, target):
    artifact = tmp_path / "spec.json"
    artifact.write_text('{"paths": {}}')
    with pytest.raises(ValueError, match="HTTP or HTTPS"):
        import_openapi(artifact, target)


def test_cli_accepts_repeatable_route_artifacts_and_profile_file():
    args = build_parser().parse_args([
        "https://authorized.example", "--openapi", "api.yaml", "--har", "traffic.har",
        "--profile", "custom-profile.yaml",
    ])
    assert args.openapi == ["api.yaml"]
    assert args.har == ["traffic.har"]
    assert args.profile == "custom-profile.yaml"
