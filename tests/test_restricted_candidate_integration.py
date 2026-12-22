"""The lab bridge requires manual review and never upgrades the passive claim."""

from copy import deepcopy

import pytest

from config.scope import ScopeContract
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.integration import run_reviewed_lab_candidate
from evidence.records import build_operation_inventory, observation_from_finding
from reasoning.hypothesis import Hypothesis


TARGET = "http://127.0.0.1:48123"


def _fixture():
    findings = [
        {"finding_id": "F-401", "type": "endpoint", "source": "openapi",
         "value": TARGET + "/users", "detail": {
             "method": "POST", "body_fields": ["email", "password", "role"]}},
        {"finding_id": "F-402", "type": "endpoint", "source": "openapi",
         "value": TARGET + "/sessions", "detail": {
             "method": "POST", "body_fields": ["email", "password"]}},
    ]
    inventory = build_operation_inventory([observation_from_finding(item) for item in findings])
    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory)).proposals
    hypothesis = Hypothesis(
        chain_type=candidate.family,
        findings_used=[{"candidate_id": candidate.candidate_id,
                        "observation_ids": list(candidate.observation_ids)}],
        reasoning="A manually reviewed lab exercise",
        steps=[{"step_id": "S1", "method": "POST", "path": "/users",
                "body": {"email": "test@example.test", "password": "lab-only", "role": "user"},
                "expect": {"status": 201}},
               {"step_id": "S2", "method": "POST", "path": "/sessions",
                "body": {"email": "test@example.test", "password": "lab-only"},
                "expect": {"status": 200}}],
        source="passive_candidate",
        human_review={"status": "approved", "action": "approve",
                      "lab_controls": {"authorized": True, "non_destructive": True}},
    )
    hypothesis.candidate_id = candidate.candidate_id
    scope = ScopeContract.for_target(TARGET)
    scope.max_total_http_requests = 5
    return inventory, candidate, hypothesis, scope


def test_manual_lab_bridge_preserves_candidate_and_projects_separate_feedback(monkeypatch):
    inventory, candidate, hypothesis, scope = _fixture()
    original_hypothesis = deepcopy(hypothesis)
    original_candidate = candidate
    called = []

    def fake_validate(executing, base_url, *, scope, approve_step):
        called.append(base_url)
        assert executing is not hypothesis
        assert approve_step(executing, 0, executing.steps[0]) is True
        scope._request_count += 1
        executing.status = "failed"
        executing.validation_reason = "Step assertions failed"
        executing.evidence = [{"method": "POST", "url": base_url + "/users",
                               "status_code": 403, "ok": False,
                               "confirmation_ok": False}]
        return False

    monkeypatch.setattr("evidence.integration.validate_hypothesis", fake_validate)
    result = run_reviewed_lab_candidate(
        candidate, inventory, hypothesis, TARGET, scope=scope,
        approve_step=lambda *_: True,
    )
    assert called == [TARGET]
    assert candidate == original_candidate
    assert hypothesis == original_hypothesis
    assert result.manual_review_override is True
    assert result.manifest.ready_for_handoff is False
    assert result.feedback.validation_outcome == "inconclusive"
    assert result.feedback.supporting_observation_ids == candidate.observation_ids
    assert result.feedback.prerequisite_checks[-1][0:2] == (
        "effect.final_confirmation", "contradicted")
    assert result.reassessed_lifecycle.validation_eligibility == "ineligible"
    assert result.reassessed_lifecycle.validation_outcome == "inconclusive"
    assert result.passive_diagnostics_changed is False
    assert result.validator_run_record["request_made"] is True


@pytest.mark.parametrize("change, error", [
    ("review", "manual lab review"),
    ("target", "loopback lab"),
    ("method", "unsupported method"),
    ("unbound", "bind one inventoried operation"),
    ("lineage", "lineage"),
    ("scope", "bounded requests"),
])
def test_manual_lab_bridge_rejects_invalid_inputs_before_validator(change, error, monkeypatch):
    inventory, candidate, hypothesis, scope = _fixture()
    target = TARGET
    if change == "review":
        hypothesis.human_review = {"status": "approved_automated"}
    elif change == "target":
        target = "https://example.test"
    elif change == "method":
        hypothesis.steps[0]["method"] = "DELETE"
    elif change == "unbound":
        hypothesis.steps[0]["path"] = "/unrelated"
    elif change == "lineage":
        hypothesis.findings_used = [{"candidate_id": candidate.candidate_id}]
    elif change == "scope":
        scope.max_total_http_requests = 300
    monkeypatch.setattr("evidence.integration.validate_hypothesis",
                        lambda *_args, **_kwargs: pytest.fail("validator was called"))
    with pytest.raises(ValueError, match=error):
        run_reviewed_lab_candidate(candidate, inventory, hypothesis, target,
                                   scope=scope, approve_step=lambda *_: True)
