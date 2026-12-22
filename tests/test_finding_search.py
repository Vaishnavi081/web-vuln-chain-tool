"""Search mechanics on synthetic labels; these are not discovery accuracy tests."""

from copy import deepcopy

from web_chain_cli.finding_search import (
    pairwise_path_baseline,
    reduce_dominated_candidates,
    score_choke_points,
    search_finding_chains,
    suggest_followup_recon,
)


GOAL = {"object_type": "result", "identity": "target", "name": "reached"}


def _predicate(name, identity="target"):
    return {"object_type": "state", "identity": identity, "name": name}


def _finding(number, prerequisites, effects):
    return {
        "finding_id": f"F-{number:03d}", "value": f"https://example.test/component/{number}",
        "evidence_spans": {f"fixture-{number}": f"Synthetic evidence for component {number}"},
        "chain_annotation": {
            "status": "reviewed", "evidence_refs": [f"fixture-{number}"],
            "preconditions": prerequisites, "capabilities": effects,
        },
    }


def _positive():
    return [
        _finding(1, [], [_predicate("start")]),
        _finding(2, [_predicate("start")], [_predicate("bridge")]),
        _finding(3, [_predicate("start"), _predicate("bridge")], [GOAL]),
    ]


def test_three_component_candidate_preserves_provenance_and_stays_non_actionable():
    report = search_finding_chains(_positive(), goal=GOAL)
    assert [item["path"] for item in report["candidates"]] == [["F-001", "F-002", "F-003"]]
    candidate = report["candidates"][0]
    assert candidate["transfers"] == [
        {"from": "F-001", "to": "F-002", "predicate": ["state", "target", "start"]},
        {"from": "F-002", "to": "F-003", "predicate": ["state", "target", "bridge"]},
        {"from": "F-001", "to": "F-003", "predicate": ["state", "target", "start"]},
    ]
    assert candidate["evidence_refs"] == ["fixture-1", "fixture-2", "fixture-3"]
    assert candidate["actionable"] is False and candidate["http_steps"] == []
    assert candidate["block_reason"] == "validation_recipe_unavailable"
    assert report["diagnostics"]["blocked_from_live_validation"] == 1
    assert candidate["ranking_score"] == 0.4
    assert candidate["ranking_method"] == "weakest_evidence_transfer"


def test_search_path_ranking_uses_predicate_evidence_status_and_can_be_configured():
    findings = _positive()
    for finding in findings:
        for predicate in (finding["chain_annotation"]["preconditions"]
                          + finding["chain_annotation"]["capabilities"]):
            predicate["status"] = "assumed"
    default = search_finding_chains(findings, goal=GOAL)["candidates"][0]
    calibrated = search_finding_chains(
        findings, goal=GOAL,
        status_weights={"assumed": 0.1, "observed": 0.9, "inferred": 0.4},
    )["candidates"][0]
    assert default["ranking_score"] == 0.25
    assert calibrated["ranking_score"] == 0.1
    assert calibrated["ranking_rationale"][0]["source_status"] == "assumed"


def test_one_field_near_miss_is_rejected_even_when_pairwise_baseline_accepts():
    positive = _positive()
    negative = deepcopy(positive)
    negative[2]["chain_annotation"]["preconditions"][0]["identity"] = "other"
    assert ["F-001", "F-002", "F-003"] in pairwise_path_baseline(positive, goal=GOAL)
    assert ["F-001", "F-002", "F-003"] in pairwise_path_baseline(negative, goal=GOAL)
    assert search_finding_chains(negative, goal=GOAL)["candidates"] == []


def test_empty_identity_is_unknown_and_cannot_join_or_satisfy_goal():
    findings = [
        _finding(1, [], [_predicate("bridge", identity="")]),
        _finding(2, [_predicate("bridge", identity="")], [GOAL]),
    ]
    assert search_finding_chains(findings, goal=GOAL)["candidates"] == []
    assert pairwise_path_baseline(findings, goal=GOAL) == []
    assert search_finding_chains(_positive(), goal={
        "object_type": "result", "identity": "", "name": "reached"})["candidates"] == []
    assert pairwise_path_baseline(_positive(), goal={
        "object_type": "result", "identity": "", "name": "reached"}) == []


def test_unreviewed_or_unattributed_finding_cannot_supply_state():
    findings = _positive()
    findings[0]["chain_annotation"]["status"] = "human_review_required"
    report = search_finding_chains(findings, goal=GOAL)
    assert report["candidates"] == []
    assert report["diagnostics"]["skipped"]["not_reviewed"] == 1
    findings = _positive()
    findings[0]["chain_annotation"]["evidence_refs"] = []
    report = search_finding_chains(findings, goal=GOAL)
    assert report["candidates"] == []
    assert report["diagnostics"]["skipped"]["missing_evidence_refs"] == 1
    findings = _positive()
    findings[0]["chain_annotation"]["evidence_refs"] = ["not-in-record"]
    report = search_finding_chains(findings, goal=GOAL)
    assert report["candidates"] == []
    assert report["diagnostics"]["skipped"]["unresolved_evidence_refs"] == 1


def test_search_respects_depth_and_target_boundary():
    assert search_finding_chains(_positive(), goal=GOAL, max_depth=2)["candidates"] == []
    bounded = search_finding_chains(_positive(), goal=GOAL, max_states=1)
    assert bounded["candidates"] == [] and bounded["diagnostics"]["truncated"] is True
    findings = _positive()
    findings[1]["value"] = "https://different.test/component/2"
    assert search_finding_chains(findings, goal=GOAL)["candidates"] == []


def test_irrelevant_explored_component_is_not_reported_as_part_of_chain():
    findings = _positive()
    findings.insert(1, _finding(4, [], [_predicate("unrelated")]))
    paths = [item["path"] for item in search_finding_chains(findings, goal=GOAL)["candidates"]]
    assert paths == [["F-001", "F-002", "F-003"]]


def test_v2_functional_gadget_chain_domains_choke_points_and_econd():
    from benchmarking.evaluate import compute_conditional_edge_metrics

    goal = {
        "object_type": "admin_access", "identity": "app", "name": "config_exec",
        "domain": "config", "status": "inferred",
    }
    findings = [
        {
            "finding_id": "V-1",
            "value": "https://generic-app.test/settings/update",
            "evidence_spans": {"e1": "Writable setting option accepted"},
            "chain_annotation": {
                "status": "reviewed",
                "node_kind": "vulnerability",
                "evidence_refs": ["e1"],
                "preconditions": [],
                "capabilities": [
                    {"object_type": "config", "identity": "app", "name": "log_path",
                     "domain": "config", "status": "observed"},
                ],
            },
        },
        {
            "finding_id": "G-1",
            "value": "https://generic-app.test/export/render",
            "evidence_spans": {"e2": "Intended logger writes message to configured log_path"},
            "chain_annotation": {
                "status": "reviewed",
                "node_kind": "functional_gadget",
                "evidence_refs": ["e2"],
                "preconditions": [
                    {"object_type": "config", "identity": "app", "name": "log_path",
                     "domain": "config", "status": "observed"},
                ],
                "capabilities": [goal],
            },
        },
        {
            "finding_id": "V-2",
            "value": "https://generic-app.test/admin/options",
            "evidence_spans": {"e3": "Alternate config overwrite route"},
            "chain_annotation": {
                "status": "reviewed",
                "node_kind": "vulnerability",
                "evidence_refs": ["e3"],
                "preconditions": [],
                "negative_preconditions": [
                    {"object_type": "control", "identity": "app", "name": "csrf_block"},
                ],
                "capabilities": [
                    {"object_type": "config", "identity": "app", "name": "log_path",
                     "domain": "config", "status": "observed"},
                ],
            },
        },
    ]
    report = search_finding_chains(findings, goal=goal, reduce_alternatives=False)
    assert report["schema_version"] == 2
    assert report["diagnostics"]["functional_gadgets_eligible"] == 1
    assert len(report["candidates"]) == 2
    assert all(item["uses_functional_gadget"] is True for item in report["candidates"])
    # G-1 is a universal choke point across both paths.
    choke = score_choke_points(report["candidates"])
    assert choke[0]["finding_id"] == "G-1"
    assert choke[0]["is_universal_choke_point"] is True
    assert choke[0]["coverage"] == 1.0

    # V-2 path adds an extra entry assumption (csrf_block absent) for the same goal -> dominated by V-1 -> G-1.
    reduced = reduce_dominated_candidates(report["candidates"])
    assert [item["path"] for item in reduced] == [["V-1", "G-1"]]

    # Evaluate node recall vs conditional edge recall (ChainAgent-style E_cond).
    predicted_edges = [(t["from"], t["to"]) for t in reduced[0]["transfers"]]
    metrics = compute_conditional_edge_metrics(
        ground_truth_nodes=["V-1", "G-1", "V-2"],
        ground_truth_edges=[("V-1", "G-1"), ("V-2", "G-1")],
        discovered_nodes=["V-1", "G-1"],
        predicted_edges=predicted_edges,
    )
    assert metrics["goal_node_recall"] == round(2 / 3, 4)
    assert metrics["conditional_edges_eligible"] == 1
    assert metrics["conditional_edge_recall"] == 1.0
    assert metrics["edge_precision"] == 1.0


def test_v2_negative_precondition_consumes_and_followup_recon():
    goal = {"object_type": "result", "identity": "target", "name": "done"}
    findings = [
        {
            "finding_id": "F-1", "value": "https://generic-app.test/1",
            "evidence_spans": {"s1": "grants blocker"},
            "chain_annotation": {
                "status": "reviewed", "evidence_refs": ["s1"],
                "preconditions": [],
                "capabilities": [{"object_type": "state", "identity": "target", "name": "blocker"}],
            },
        },
        {
            "finding_id": "F-2", "value": "https://generic-app.test/2",
            "evidence_spans": {"s2": "blocked if blocker present"},
            "chain_annotation": {
                "status": "reviewed", "evidence_refs": ["s2"],
                "preconditions": [],
                "negative_preconditions": [{"object_type": "state", "identity": "target", "name": "blocker"}],
                "capabilities": [{"object_type": "state", "identity": "target", "name": "token"}],
            },
        },
        {
            "finding_id": "F-3", "value": "https://generic-app.test/3",
            "evidence_spans": {"s3": "consumes one-shot token"},
            "chain_annotation": {
                "status": "reviewed", "evidence_refs": ["s3"],
                "preconditions": [{"object_type": "state", "identity": "target", "name": "token"}],
                "consumes": [{"object_type": "state", "identity": "target", "name": "token"}],
                "capabilities": [goal],
            },
        },
    ]
    report = search_finding_chains(findings, goal=goal)
    assert [item["path"] for item in report["candidates"]] == [["F-2", "F-3"]]

    # Unreachable goal emits advisory, non-auto-executed follow-up recon hints.
    unmet_findings = [{
        "finding_id": "F-9", "value": "https://generic-app.test/upload",
        "evidence_spans": {"s9": "needs session"},
        "chain_annotation": {
            "status": "reviewed", "evidence_refs": ["s9"],
            "preconditions": [{"object_type": "session", "identity": "target", "name": "admin", "domain": "session"}],
            "capabilities": [goal],
        },
    }]
    dead_end = search_finding_chains(unmet_findings, goal=goal)
    assert dead_end["candidates"] == []
    assert any(
        hint["domain"] == "session" and hint["auto_executed"] is False
        for hint in dead_end["diagnostics"]["followup_recon"]
    )


def test_missing_preconditions_are_scoped_to_the_consumer_host():
    prerequisite = {"object_type": "session", "identity": "target", "name": "ready"}
    producer = _finding(1, [], [prerequisite])
    consumer = _finding(2, [prerequisite], [GOAL])
    consumer["value"] = "https://other.test/component/2"

    hints = suggest_followup_recon([producer, consumer], goal=GOAL)
    missing = [hint for hint in hints if hint["needed_by"] == "F-002"]
    assert len(missing) == 1
    assert missing[0]["host"] == "other.test"
    assert missing[0]["predicate"] == ["session", "target", "ready"]
    assert missing[0]["recommended_scanners"] == []
    assert missing[0]["direction"] == "review_evidence"

    consumer["value"] = "https://example.test/component/2"
    assert not any(
        hint["needed_by"] == "F-002"
        for hint in suggest_followup_recon([producer, consumer], goal=GOAL)
    )


def test_chain_graph_capability_goal_and_choke_points():
    from web_chain_cli.chain_graph import build_graph, propose_chains

    findings = [
        {
            "finding_id": "F-1", "source_tool": "katana", "primary_class": "exposure",
            "asset": {"url": "https://generic.test/a", "host": "generic.test", "path": "/a"},
            "parameters": [], "severity": "medium", "detail": "token_leak",
            "capabilities": [{"object_type": "session", "identity": "user", "name": "jwt"}],
            "preconditions": [],
        },
        {
            "finding_id": "F-2", "source_tool": "nuclei", "primary_class": "authz",
            "asset": {"url": "https://generic.test/b", "host": "generic.test", "path": "/b"},
            "parameters": [], "severity": "high", "detail": "admin",
            "preconditions": [{"object_type": "session", "identity": "user", "name": "jwt"}],
            "capabilities": [{"object_type": "admin_access", "identity": "app", "name": "panel"}],
        },
    ]
    graph = build_graph(findings)
    result = propose_chains(
        graph,
        goal_capability={"object_type": "admin_access", "identity": "app", "name": "panel"},
    )
    assert result["goal_mode"] == "capability"
    assert result["schema_version"] == 2
    assert len(result["chains"]) == 1
    assert result["choke_points"][0]["is_universal_choke_point"] is True
