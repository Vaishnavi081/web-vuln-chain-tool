from web_chain_cli.live_planner import (
    ACTION_LIBRARY,
    build_initial_state,
    build_live_planning_report,
)


def test_initial_predicates_only_come_from_findings():
    state, provenance = build_initial_state([{
        "finding_id": "F-001", "primary_class": "authn", "value": "https://app.test/login",
    }], "https://app.test/")
    assert state == frozenset({("authn_surface", "app.test")})
    assert provenance[("authn_surface", "app.test")] == ["F-001"]


def test_observed_surfaces_do_not_unlock_exploit_actions():
    report = build_live_planning_report([
        {"finding_id": "F-001", "primary_class": "authn", "value": "https://app.test/login"},
        {"finding_id": "F-002", "primary_class": "authz", "value": "https://app.test/admin"},
    ], "https://app.test/", objective="admin-access")
    assert report["plans"] == []
    assert {item["predicate"] for item in report["initial_predicates"]} == {
        "authn_surface", "authz_surface",
    }


def test_explicit_e2_finding_unlocks_only_its_confirmed_predicate():
    state, provenance = build_initial_state([{
        "finding_id": "F-001", "primary_class": "authn", "value": "https://app.test/login",
        "evidence_grade": "E2",
    }], "https://app.test/")
    assert state == frozenset({
        ("authn_surface", "app.test"), ("authn_weak", "app.test"),
    })
    assert provenance[("authn_weak", "app.test")] == ["F-001"]


def test_partial_authn_probe_does_not_become_authn_weak():
    state, _ = build_initial_state([{
        "finding_id": "F-018", "primary_class": "authn", "value": "https://app.test/login",
        "evidence_status": "partial", "chain_roles": ["partial_effect"],
    }], "https://app.test/")
    assert ("authn_surface", "app.test") in state
    assert ("authn_weak", "app.test") not in state


def test_planner_enforces_authentication_precondition_and_consumes_secret():
    findings = [
        {"finding_id": "F-001", "primary_class": "authz", "value": "https://app.test/admin", "evidence_grade": "E2"},
    ]
    report = build_live_planning_report(findings, "https://app.test/", objective="admin-access")
    assert report["plans"] == []
    findings.append({
        "finding_id": "F-002", "primary_class": "exposure", "value": "https://app.test/js", "evidence_grade": "E2",
    })
    report = build_live_planning_report(findings, "https://app.test/", objective="admin-access")
    assert report["plans"]
    plan = report["plans"][0]
    assert plan["actions"] == ["handoff_credential", "bypass_authn", "bypass_authz"]
    assert ("exposed_secret", "app.test") in {
        (item["predicate"], item["host"]) for item in report["initial_predicates"]
    }
    assert plan["label"] == "candidate"
    assert plan["verification_required"] is True
    assert plan["http_steps"] == []


def test_injection_plan_is_bounded_and_never_emits_http_steps():
    report = build_live_planning_report([{
        "finding_id": "F-001", "primary_class": "injection", "value": "https://app.test/search", "evidence_grade": "E2",
    }], "https://app.test/")
    assert report["plans"][0]["actions"] == ["exploit_injection"]
    assert report["plans"][0]["goal_reached"] == ["code_execution"]
    assert report["invariants"] == {
        "planner_output_candidate_only": True,
        "planner_actions_execute_http": False,
        "closed_action_allowlist": True,
        "predicates_from_findings_only": True,
    }
    assert {action.action_id for action in ACTION_LIBRARY} == {
        "handoff_credential", "bypass_authn", "bypass_authz", "hijack_session",
        "exploit_injection", "exploit_client_policy", "exfiltrate_data",
    }


def test_graph_and_planner_comparison_is_recorded():
    report = build_live_planning_report([{
        "finding_id": "F-001", "primary_class": "injection", "value": "https://app.test/search", "evidence_grade": "E2",
    }], "https://app.test/")
    comparison = report["comparison"]
    assert {"graph_chain_count", "pddl_chain_count", "overlap", "graph_only", "pddl_only"} <= comparison.keys()
    assert comparison["pddl_chain_count"] == 1


def test_data_access_objective_has_a_bounded_plan():
    report = build_live_planning_report([
        {"finding_id": "F-001", "primary_class": "authn", "value": "https://app.test/login", "evidence_grade": "E2"},
        {"finding_id": "F-002", "primary_class": "data_flow", "value": "https://app.test/data", "evidence_grade": "E2"},
    ], "https://app.test/", objective="data-access")
    assert report["plans"][0]["actions"] == ["bypass_authn", "exfiltrate_data"]
    assert report["plans"][0]["goal_reached"] == ["data_exposed"]


def test_supporting_finding_ids_follow_selected_action_preconditions():
    report = build_live_planning_report([
        {"finding_id": "F-001", "primary_class": "authz", "value": "https://app.test/admin", "evidence_grade": "E2"},
        {"finding_id": "F-002", "primary_class": "exposure", "value": "https://app.test/js", "evidence_grade": "E2"},
        {"finding_id": "F-003", "primary_class": "configuration", "value": "https://app.test/"},
    ], "https://app.test/", objective="admin-access")
    assert report["plans"][0]["supporting_finding_ids"] == ["F-001", "F-002"]


def test_data_flow_plan_is_a_security_impact_goal():
    report = build_live_planning_report([
        {"finding_id": "F-001", "primary_class": "authn", "value": "https://app.test/login", "evidence_grade": "E2"},
        {"finding_id": "F-002", "primary_class": "data_flow", "value": "https://app.test/data", "evidence_grade": "E2"},
    ], "https://app.test/", objective="security-impact")
    assert report["plans"][0]["actions"] == ["bypass_authn", "exfiltrate_data"]
    assert report["plans"][0]["goal_reached"] == ["data_exposed"]


def test_session_hijack_is_a_data_access_goal():
    report = build_live_planning_report([
        {"finding_id": "F-001", "primary_class": "authn", "value": "https://app.test/login", "evidence_grade": "E2"},
        {"finding_id": "F-002", "primary_class": "session", "value": "https://app.test/session", "evidence_grade": "E2"},
    ], "https://app.test/", objective="data-access")
    assert report["plans"][0]["actions"] == ["bypass_authn", "hijack_session"]
    assert "session_hijack" in report["plans"][0]["goal_reached"]
