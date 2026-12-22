from config.profiles import detect_profile, get_profile
from main import build_parser
from normalize.interpretation import annotate_findings
from normalize.profile_routes import declared_profile_routes
from reasoning.react_loop import _get_fallback_hypotheses, _infer_login_path, generate_hypotheses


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

    assert len(declared) == 4
    login = next(item for item in declared if item["value"].endswith("/rest/user/login"))
    assert login["value"] == "http://127.0.0.1:3000/rest/user/login"
    assert login["type"] == "declared_endpoint"
    assert login["source"] == "profile"
    assert login["primary_class"] == "authn"
    assert login["detail"]["reference_kind"] == "profile_declaration"
    assert login["detail"]["method"] == "POST"
    assert login["detail"]["body_fields"] == ["email", "password"]
    assert "not independently reached" in login["what_this_does_not_establish"]
    assert any(item["value"].endswith("/api/Users")
               and item["detail"]["method"] == "POST" for item in declared)
    assert any(item["value"].endswith("/api/Users")
               and item["detail"]["method"] == "GET" for item in declared)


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


def test_auto_profile_uses_complete_distinctive_route_signature_only():
    routes = [
        {"type": "endpoint", "value": "http://target.test/rest/user/login"},
        {"type": "hidden_endpoint", "value": "http://target.test/api/Users"},
    ]
    assert detect_profile(routes) == "juice-shop"
    assert detect_profile(routes[:1]) is None
    assert build_parser().parse_args(["http://target.test"]).profile == "auto"


def test_juice_shop_profile_binds_two_account_basket_check_to_observed_routes():
    findings = [
        {"type": "endpoint", "value": "http://target.test/api/Users",
         "detail": {"method": "POST"}},
        {"type": "endpoint", "value": "http://target.test/rest/user/login",
         "detail": {"method": "POST"}},
            {"type": "hidden_endpoint", "value": "http://target.test/rest/basket/{basket_id}",
             "detail": {"method": "GET"}},
    ]
    hypotheses = generate_hypotheses(
        findings, target_chains=["multi_session_idor_read"],
        profile="juice-shop", use_llm=False,
    )
    assert len(hypotheses) == 1
    hypothesis = hypotheses[0]
    assert hypothesis.steps[1]["extract"] == {
        "owner_token": "authentication.token", "object_id": "authentication.bid",
    }
    assert hypothesis.steps[3]["extract"] == {
        "principal_id": "data.id", "principal_role": "data.role",
    }
    assert hypothesis.steps[-1]["path"] == "/rest/basket/{{object_id}}"
    assert hypothesis.steps[-1]["requires_principal_role"] == "regular"
    assert hypothesis.steps[-1]["confirm"] == {
        "json_equals": {"data.UserId": "{{owner_id}}"},
        "json_not_equals": {"data.UserId": "{{principal_id}}"},
    }
