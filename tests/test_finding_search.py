"""Search mechanics on synthetic labels; these are not discovery accuracy tests."""

from copy import deepcopy

from web_chain_cli.finding_search import pairwise_path_baseline, search_finding_chains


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
