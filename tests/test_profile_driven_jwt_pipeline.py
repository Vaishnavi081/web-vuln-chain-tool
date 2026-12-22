import yaml

from config.scope import ScopeContract
from config.settings import LIMITED_AUTOMATED_CHAIN_TYPES
from reasoning.chain_contracts import evaluate_deterministic_contracts
from web_chain_cli.live_review import review_hypotheses


def _jwt_contract():
    return {
        "adapter": "profile-driven-token-fixture",
        "login_path": "/identity/session",
        "login_method": "POST",
        "login_content_type": "application/json",
        "login_fields": ["handle", "passphrase"],
        "login_field_values": {
            "handle": "fixture-actor",
            "passphrase": "fixture-only-value",
        },
        "protected_path": "/operations/privileged-overview",
        "protected_method": "GET",
        "jwt_workflow": {
            "token_path": "session.jwt",
            "auth_header": "Authorization",
            "auth_prefix": "Bearer ",
            "strategy": "none",
            "claim_overrides": {"access": {"level": "operator"}},
            "baseline_denial_statuses": [401, 403],
            "success_statuses": [200],
            "confirmation": {
                "json_equals": {"access.level": "operator"},
            },
        },
    }


def _openapi_document(contract):
    token_path = contract["jwt_workflow"]["token_path"]
    confirmation_paths = contract["jwt_workflow"]["confirmation"]["json_equals"]

    def schema_for(paths):
        root = {"type": "object", "properties": {}}
        for path in paths:
            current = root
            for part in path.split("."):
                properties = current.setdefault("properties", {})
                current = properties.setdefault(
                    part, {"type": "object", "properties": {}},
                )
        return root

    return {
        "openapi": "3.0.3",
        "paths": {
            contract["login_path"]: {
                "post": {
                    "x-web-chain-role": "authentication",
                    "requestBody": {"content": {
                        "application/json": {"schema": {"type": "object", "properties": {
                            field: {"type": "string"}
                            for field in contract["login_fields"]
                        }}},
                    }},
                    "responses": {"200": {"content": {
                        "application/json": {"schema": schema_for([token_path])},
                    }}},
                },
            },
            contract["protected_path"]: {
                "get": {
                    "x-web-chain-role": "privileged_access",
                    "responses": {"200": {"content": {
                        "application/json": {"schema": schema_for(confirmation_paths)},
                    }}},
                },
            },
        },
    }


def _write_profile_and_openapi(tmp_path, contract):
    profile_path = tmp_path / "profile.yml"
    openapi_path = tmp_path / "openapi.yml"
    profile_path.write_text(yaml.safe_dump(contract), encoding="utf-8")
    openapi_path.write_text(
        yaml.safe_dump(_openapi_document(contract)), encoding="utf-8",
    )
    return profile_path, openapi_path


def test_unsigned_token_contract_binds_only_profile_and_observed_operations(tmp_path):
    contract = _jwt_contract()
    profile_path, openapi_path = _write_profile_and_openapi(tmp_path, contract)
    from normalize.imported_specs import import_openapi

    findings, _ = import_openapi(openapi_path, "https://fixture.invalid")
    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=str(profile_path), target_chains=["jwt_forgery_to_admin"],
    )

    assert len(hypotheses) == 1
    assert hypotheses[0].chain_type == "jwt_forgery_to_admin"
    assert hypotheses[0].steps[2]["overrides"] == contract["jwt_workflow"]["claim_overrides"]
    assert hypotheses[0].steps[1]["path"] == hypotheses[0].steps[3]["path"]
    assert hypotheses[0].runtime_secrets["jwt_login_value_2"] == "fixture-only-value"
    assert diagnostics[0]["state"] == "ready"


def test_unsigned_token_contract_abstains_without_explicit_security_contract(tmp_path):
    contract = _jwt_contract()
    profile = dict(contract)
    profile.pop("jwt_workflow")
    profile_path = tmp_path / "incomplete.yml"
    profile_path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    openapi_path = tmp_path / "openapi.yml"
    openapi_path.write_text(
        yaml.safe_dump(_openapi_document(contract)), encoding="utf-8",
    )
    from normalize.imported_specs import import_openapi

    findings, _ = import_openapi(openapi_path, "https://fixture.invalid")
    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=str(profile_path), target_chains=["jwt_forgery_to_admin"],
    )
    assert hypotheses == []
    assert diagnostics[0]["state"] == "abstained"
    assert "profile.jwt_workflow" in diagnostics[0]["missing"]


def test_conflicting_imported_operation_roles_force_abstention(tmp_path):
    contract = _jwt_contract()
    profile_path, openapi_path = _write_profile_and_openapi(tmp_path, contract)
    from normalize.imported_specs import import_openapi

    findings, _ = import_openapi(openapi_path, "https://fixture.invalid")
    findings.append({
        "type": "endpoint", "value": "https://fixture.invalid/identity/session",
        "source": "second-openapi", "detail": {
            "method": "POST", "operation_role": "registration",
        },
    })
    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=str(profile_path), target_chains=["jwt_forgery_to_admin"],
    )

    assert hypotheses == []
    assert diagnostics[0]["state"] == "abstained"
    assert any("conflicting" in item for item in diagnostics[0]["missing"])


def test_profile_bound_jwt_hypothesis_is_held_by_unattended_gate(tmp_path):
    contract = _jwt_contract()
    profile_path, openapi_path = _write_profile_and_openapi(tmp_path, contract)
    from normalize.imported_specs import import_openapi

    findings, _ = import_openapi(openapi_path, "https://fixture.invalid")
    hypotheses, diagnostics = evaluate_deterministic_contracts(
        findings, profile=str(profile_path), target_chains=["jwt_forgery_to_admin"],
    )
    assert len(hypotheses) == 1
    assert diagnostics[0]["state"] == "ready"
    assert "jwt_forgery_to_admin" not in LIMITED_AUTOMATED_CHAIN_TYPES
    assert set(LIMITED_AUTOMATED_CHAIN_TYPES) == {
        "mass_assignment_to_admin", "multi_session_idor_read",
    }

    events = []
    assert review_hypotheses(
        hypotheses, "https://fixture.invalid", events,
        scope=ScopeContract.for_target("https://fixture.invalid"), automated=True,
    ) == []
    assert hypotheses[0].human_review["status"] == "held_automated"
    assert "outside the unattended allowlist" in hypotheses[0].validation_reason
