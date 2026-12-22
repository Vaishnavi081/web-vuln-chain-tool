from threading import Thread

import yaml

from fixtures.positive_chain.alternate_mass_assignment import AlternateMassAssignmentServer
from fixtures.positive_chain.portable_idor import PortableIdorServer
from config.settings import LIMITED_AUTOMATED_CHAIN_TYPES
from reasoning.chain_contracts import (
    evaluate_deterministic_contracts,
    generate_deterministic_hypotheses,
)
from validation.validator import validate_hypothesis


def test_empty_selected_chain_set_does_not_restore_automated_families():
    hypotheses, diagnostics = evaluate_deterministic_contracts([], target_chains=[])
    assert hypotheses == []
    assert diagnostics == []


def test_none_selected_chain_set_uses_automated_defaults():
    hypotheses, diagnostics = evaluate_deterministic_contracts([], target_chains=None)
    assert hypotheses == []
    assert {item["family"] for item in diagnostics} == set(LIMITED_AUTOMATED_CHAIN_TYPES)
    assert all(item["state"] == "abstained" for item in diagnostics)


def _portable_profile(path):
    profile = {
        "adapter": "portable-fixture",
        "registration_domain": "example.test",
        "idor_workflow": {
            "register_path": "/accounts",
            "login_path": "/sessions",
            "create_mode": "request",
            "create_path": "/records",
            "object_path": "/records/{record_id}",
            "identity_field": "email",
            "password_field": "password",
            "identity_template": "principal-{run}-{principal}@example.test",
            "auth_header": "Authorization",
            "auth_prefix": "Bearer ",
            "token_path": "session.token",
            "registration_id_path": "account.id",
            "principal_id_source": "login",
            "principal_id_path": "session.account.id",
            "principal_role_path": "session.account.role",
            "object_id_path": "record.id",
            "owner_id_path": "record.owner.accountId",
            "marker_path": "record.tag",
            "marker_field": "tag",
        },
    }
    path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    return str(path)


def _portable_findings(base_url):
    return [
        {"type": "endpoint", "value": base_url + route, "source": "openapi",
         "detail": {"method": method}}
        for method, route in (
            ("POST", "/accounts"), ("POST", "/sessions"),
            ("POST", "/records"), ("GET", "/records/{record_id}"),
        )
    ]


def test_hypothesis_is_stable_for_identical_evidence_and_profile(tmp_path):
    base_url = "https://fixture.invalid"
    profile = _portable_profile(tmp_path / "portable-profile.yml")
    findings = _portable_findings(base_url)
    first = generate_deterministic_hypotheses(findings, profile=profile)
    second = generate_deterministic_hypotheses(list(reversed(findings)), profile=profile)

    assert [item.to_dict() for item in first] == [item.to_dict() for item in second]
    assert len(first) == 1
    assert first[0].source == "deterministic_contract"
    assert first[0].chain_type == "multi_session_idor_read"
    assert first[0].react_trace[-1]["contract_id"] == "cross-account-object-read-v1"
    assert {binding["route"] for binding in first[0].react_trace[-1]["operation_evidence"]} == {
        "/accounts", "/sessions", "/records", "/records/{record_id}",
    }


def test_idor_contract_uses_profile_account_field_names(tmp_path):
    profile_path = tmp_path / "handle-profile.yml"
    _portable_profile(profile_path)
    profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    profile["idor_workflow"]["identity_field"] = "handle"
    profile["idor_workflow"]["password_field"] = "passphrase"
    profile["idor_workflow"]["identity_template"] = "handle-{run}-{principal}"
    profile_path.write_text(yaml.safe_dump(profile), encoding="utf-8")

    hypotheses = generate_deterministic_hypotheses(
        _portable_findings("https://fixture.invalid"), profile=str(profile_path),
    )

    assert len(hypotheses) == 1
    hypothesis = hypotheses[0]
    assert set(hypothesis.steps[0]["body"]) == {"handle", "passphrase"}
    assert "@" not in hypothesis.runtime_secrets["owner_identity"]
    from validation.principal_controls import chain_control_issue
    assert chain_control_issue(hypothesis.chain_type, hypothesis.steps) is None


def test_different_route_and_response_shape_confirms_cross_account_read(tmp_path):
    server = PortableIdorServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    profile = _portable_profile(tmp_path / "portable-profile.yml")
    try:
        hypotheses = generate_deterministic_hypotheses(
            _portable_findings(base_url), profile=profile,
        )
        assert len(hypotheses) == 1
        assert validate_hypothesis(hypotheses[0], base_url)
        assert hypotheses[0].status == "confirmed"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_owner_enforcement_refutes_the_same_deterministic_contract(tmp_path):
    server = PortableIdorServer(("127.0.0.1", 0), enforce_owner=True)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    profile = _portable_profile(tmp_path / "portable-profile.yml")
    try:
        hypotheses = generate_deterministic_hypotheses(
            _portable_findings(base_url), profile=profile,
        )
        assert len(hypotheses) == 1
        assert not validate_hypothesis(hypotheses[0], base_url)
        assert hypotheses[0].status != "confirmed"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_mass_assignment_contract_binds_alternate_routes_and_field_names(tmp_path):
    server = AlternateMassAssignmentServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    profile = {
        "adapter": "alternate-fixture",
        "registration_domain": "example.test",
        "registration_identity_field": "handle",
        "registration_password_field": "passphrase",
        "login_identity_field": "handle",
        "login_password_field": "passphrase",
        "registration_fields": ["handle", "passphrase", "permission"],
        "login_fields": ["handle", "passphrase"],
        "privilege_fields": ["permission"],
        "privilege_values": {"permission": "root"},
        "register_path": "/identity/new",
        "register_method": "POST",
        "register_content_type": "application/json",
        "login_path": "/sessions",
        "login_method": "POST",
        "login_content_type": "application/json",
        "protected_path": "/control",
        "protected_method": "GET",
        "token_paths": ["session.token"],
        "registration_assertion": {"account.permission": "root"},
        "admin_confirmation": {"json_equals": {"security.access": "root"}},
    }
    profile_path = tmp_path / "alternate-profile.yml"
    profile_path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    findings = [
        {"type": "endpoint", "value": base_url + "/identity/new", "source": "openapi",
         "detail": {"method": "POST", "content_type": "application/json",
                    "input_names": ["handle", "passphrase", "permission"]}},
        {"type": "endpoint", "value": base_url + "/sessions", "source": "openapi",
         "detail": {"method": "POST", "content_type": "application/json",
                    "input_names": ["handle", "passphrase"]}},
        {"type": "endpoint", "value": base_url + "/control", "source": "openapi",
         "detail": {"method": "GET"}, "response_context": {"status": 403}},
    ]
    try:
        hypotheses = generate_deterministic_hypotheses(findings, profile=str(profile_path))
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert hypothesis.chain_type == "mass_assignment_to_admin"
        assert [step["path"] for step in hypothesis.steps] == [
            "/identity/new", "/sessions", "/control",
        ]
        assert hypothesis.steps[0]["body"]["permission"] == "root"
        assert validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "confirmed"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_alternate_mass_assignment_contract_abstains_when_privilege_is_ignored(tmp_path):
    server = AlternateMassAssignmentServer(
        ("127.0.0.1", 0), allow_privilege_assignment=False,
    )
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    profile = {
        "adapter": "alternate-fixture",
        "registration_domain": "example.test",
        "registration_identity_field": "handle",
        "registration_password_field": "passphrase",
        "login_identity_field": "handle",
        "login_password_field": "passphrase",
        "registration_fields": ["handle", "passphrase", "permission"],
        "login_fields": ["handle", "passphrase"],
        "privilege_fields": ["permission"],
        "privilege_values": {"permission": "root"},
        "register_path": "/identity/new", "register_method": "POST",
        "register_content_type": "application/json",
        "login_path": "/sessions", "login_method": "POST",
        "login_content_type": "application/json",
        "protected_path": "/control", "protected_method": "GET",
        "token_paths": ["session.token"],
        "registration_assertion": {"account.permission": "root"},
        "admin_confirmation": {"json_equals": {"security.access": "root"}},
    }
    profile_path = tmp_path / "alternate-profile.yml"
    profile_path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    findings = [
        {"type": "endpoint", "value": base_url + "/identity/new", "source": "openapi",
         "detail": {"method": "POST", "input_names": [
             "handle", "passphrase", "permission"]}},
        {"type": "endpoint", "value": base_url + "/sessions", "source": "openapi",
         "detail": {"method": "POST", "input_names": ["handle", "passphrase"]}},
        {"type": "endpoint", "value": base_url + "/control", "source": "openapi",
         "detail": {"method": "GET"}},
    ]
    try:
        hypotheses = generate_deterministic_hypotheses(findings, profile=str(profile_path))
        assert len(hypotheses) == 1
        assert validate_hypothesis(hypotheses[0], base_url) is False
        assert hypotheses[0].status != "confirmed"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_incomplete_route_inventory_abstains_instead_of_making_partial_chain():
    findings = [
        {"type": "endpoint", "value": "https://app.example/accounts",
         "source": "openapi", "detail": {"method": "POST"}},
    ]
    assert generate_deterministic_hypotheses(findings, profile="generic") == []


def test_abstention_diagnostics_name_missing_profile_and_observations():
    findings = [
        {"type": "endpoint", "value": "https://app.example/accounts",
         "source": "openapi", "detail": {"method": "POST"}},
    ]
    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile="generic",
    )

    assert hypotheses == []
    assert {item["state"] for item in diagnostics} == {"abstained"}
    mass = next(item for item in diagnostics if item["family"] == "mass_assignment_to_admin")
    idor = next(item for item in diagnostics if item["family"] == "multi_session_idor_read")
    assert "profile.register_path" in mass["missing"]
    assert idor["missing"] == ["profile.idor_workflow"]

    _, profile_bound_diagnostics = evaluate_deterministic_contracts(
        findings, profile="test-fixture", target_chains=["mass_assignment_to_admin"],
    )
    profile_bound_mass = profile_bound_diagnostics[0]
    assert any(item.startswith("observed operation") for item in profile_bound_mass["missing"])


def test_limited_chain_apis_do_not_call_model_for_hypothesis_generation(tmp_path, monkeypatch):
    from reasoning import agentic_loop, react_loop

    profile = _portable_profile(tmp_path / "portable-profile.yml")
    findings = _portable_findings("https://fixture.invalid")

    def reject_model_call(*_args, **_kwargs):
        raise AssertionError("limited chain generation must not call the model")

    monkeypatch.setattr(agentic_loop, "ask_llm", reject_model_call)
    monkeypatch.setattr(react_loop, "ask_llm", reject_model_call)
    direct = react_loop.generate_hypotheses(
        findings, profile=profile, use_llm=True,
        target_chains=["multi_session_idor_read"],
    )
    rag = agentic_loop.generate_hypotheses(
        findings, profile=profile, use_rag=True, use_llm=True,
        target_chains=["multi_session_idor_read"],
    )

    assert direct[0].to_dict() == rag[0].to_dict()
    assert direct[0].source == "deterministic_contract"


def test_privilege_field_name_alone_does_not_select_mass_assignment(tmp_path):
    profile = {
        "adapter": "field-name-only-fixture",
        "registration_domain": "example.test",
        "register_path": "/accounts", "register_method": "POST",
        "register_content_type": "application/json",
        "login_path": "/sessions", "login_method": "POST",
        "login_content_type": "application/json",
        "protected_path": "/control", "protected_method": "GET",
        "registration_fields": ["email", "password", "role"],
        "login_fields": ["email", "password"],
        "registration_assertion": {"account.role": "admin"},
        "admin_confirmation": {"json_equals": {"access": "admin"}},
    }
    profile_path = tmp_path / "field-name-only.yml"
    profile_path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    findings = [
        {"type": "endpoint", "value": "https://fixture.invalid/accounts",
         "source": "openapi", "detail": {"method": "POST", "input_names": [
             "email", "password", "role"]}},
        {"type": "endpoint", "value": "https://fixture.invalid/sessions",
         "source": "openapi", "detail": {"method": "POST", "input_names": [
             "email", "password"]}},
        {"type": "endpoint", "value": "https://fixture.invalid/control",
         "source": "openapi", "detail": {"method": "GET"}},
    ]

    assert generate_deterministic_hypotheses(findings, profile=str(profile_path)) == []
