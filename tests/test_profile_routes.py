from config.profiles import get_profile
from normalize.interpretation import annotate_findings
from normalize.profile_routes import declared_profile_routes
from reasoning.react_loop import _get_fallback_hypotheses, _infer_login_path


def test_profile_seeds_only_routes_missing_from_recon_and_labels_provenance():
    findings = [{
        "type": "hidden_endpoint",
        "value": "http://127.0.0.1:3000/api/Users",
        "source": "ffuf",
        "response_context": {"status": 401, "media_type": "text/html"},
        "detail": "status=401",
    }]
    declared = declared_profile_routes(
        findings, get_profile("juice-shop"), "http://127.0.0.1:3000",
    )

    assert len(declared) == 1
    login = declared[0]
    assert login["value"] == "http://127.0.0.1:3000/rest/user/login"
    assert login["type"] == "declared_endpoint"
    assert login["source"] == "profile"
    assert login["primary_class"] == "authn"
    assert login["detail"]["reference_kind"] == "profile_declaration"
    assert login["detail"]["method"] == "POST"
    assert login["detail"]["body_fields"] == ["email", "password"]
    assert "not independently reached" in login["what_this_does_not_establish"]


def test_declared_login_route_can_bind_mass_assignment_plan_without_calling_it_recon():
    findings = [{
        "type": "hidden_endpoint",
        "value": "http://127.0.0.1:3000/api/Users",
        "source": "ffuf",
        "response_context": {"status": 401, "media_type": "text/html"},
        "detail": "status=401",
    }]
    declared = declared_profile_routes(
        findings, get_profile("juice-shop"), "http://127.0.0.1:3000",
    )
    annotated = annotate_findings([*findings, *declared])

    assert _infer_login_path(annotated, profile="juice-shop") == "/rest/user/login"
    plan = _get_fallback_hypotheses(annotated, profile="juice-shop")["mass_assignment_to_admin"]
    assert [step["path"] for step in plan.steps] == [
        "/api/Users", "/rest/user/login", "/api/Users",
    ]
    assert plan.steps[1]["method"] == "POST"
    assert plan.steps[1]["body"].keys() == {"email", "password"}
    assert plan.steps[1]["expect"]["json_has"] == "authentication.token"
    assert plan.steps[1]["extract"] == {"token": "authentication.token"}
    assert plan.steps[2]["headers"] == {"Authorization": "Bearer {{token}}"}
    assert plan.steps[2]["expect"] == {
        "status": 200, "body_differs_from_unauthenticated": True,
    }
    assert plan.steps[2]["confirm"] == {"body_differs_from_unauthenticated": True}


def test_observed_javascript_route_prevents_duplicate_profile_seed():
    findings = [{
        "type": "discovered_endpoint",
        "value": "http://127.0.0.1:3000/rest/user/login",
        "source": "katana_js_route",
        "detail": {"method": "POST", "reference_kind": "script_request"},
    }]
    declared = declared_profile_routes(
        findings, get_profile("juice-shop"), "http://127.0.0.1:3000",
    )
    assert not any(item["value"].endswith("/rest/user/login") for item in declared)


def test_non_endpoint_record_at_same_path_does_not_suppress_profile_route():
    findings = [{
        "type": "parameter",
        "value": "http://127.0.0.1:3000/rest/user/login?next=",
        "source": "arjun",
    }]
    declared = declared_profile_routes(
        findings, get_profile("juice-shop"), "http://127.0.0.1:3000",
    )
    assert any(item["value"].endswith("/rest/user/login") for item in declared)
