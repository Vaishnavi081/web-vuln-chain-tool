"""Feedback ingestion stays append-only, deterministic, and non-authorizing."""

from dataclasses import replace

from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.feedback import (FeedbackLedger, LifecycleLedger, ReconsiderationPolicy,
                                ValidatorObservation, append_lifecycle_events,
                                ingest_validation_feedback, reconsider_candidate)
from evidence.handoff import build_handoff_manifest, feedback_from_run_record
from evidence.records import build_operation_inventory, observation_from_finding


def _candidate():
    findings = [
        {"finding_id": "F-501", "type": "endpoint", "source": "openapi",
         "value": "https://app.example/users", "detail": {
             "method": "POST", "body_fields": ["email", "password", "role"]}},
        {"finding_id": "F-502", "type": "endpoint", "source": "openapi",
         "value": "https://app.example/sessions", "detail": {
             "method": "POST", "body_fields": ["email", "password"]}},
    ]
    inventory = build_operation_inventory([observation_from_finding(item) for item in findings])
    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory)).proposals
    manifest = build_handoff_manifest(candidate, inventory)
    return candidate, manifest


def _feedback(candidate, manifest, *, outcome="failed", checked=False, created="2026-01-01T00:00:00Z"):
    record = {"schema_version": 1, "candidate_id": candidate.candidate_id,
              "created_at": created, "request_made": True, "chain_outcome": outcome,
              "observations": [{"step_id": "FINAL", "request_completed": True, "status_code": 403,
                                "confirmation_ok": ((outcome == "confirmed") if checked else None)}]}
    feedback = feedback_from_run_record(record, manifest)
    return feedback, record


def test_feedback_ingestion_is_idempotent_and_does_not_strengthen_duplicates():
    candidate, manifest = _candidate()
    feedback, record = _feedback(candidate, manifest, checked=True)
    first = ingest_validation_feedback(feedback, record, FeedbackLedger())
    second = ingest_validation_feedback(feedback, record, first.ledger)
    assert first.added_observation_ids
    assert second.added_observation_ids == ()
    assert second.duplicate_observation_ids == first.added_observation_ids
    assert len(second.ledger.observations) == len(first.ledger.observations)
    assert all(item.outcome == "contradicted" for item in first.ledger.observations
               if item.prerequisite_id == "effect.final_confirmation")
    assert first.ledger.observations[0].validator_step_ids == ("FINAL",)
    assert all(item.source_observation_ids for item in first.ledger.observations
               if item.prerequisite_id == "effect.final_confirmation")


def test_distinct_run_conflicting_evidence_is_retained_and_reassessment_audited():
    candidate, manifest = _candidate()
    failed, record_a = _feedback(candidate, manifest, outcome="failed", checked=True)
    passed, record_b = _feedback(candidate, manifest, outcome="confirmed", checked=True,
                                 created="2026-01-02T00:00:00Z")
    ledger = ingest_validation_feedback(failed, record_a, FeedbackLedger()).ledger
    reconciliation = ingest_validation_feedback(passed, record_b, ledger)
    assert reconciliation.ledger.observations
    assert reconciliation.cross_run_contradictory_observation_ids
    reassessment = reconsider_candidate(candidate, reconciliation.ledger,
                                        ReconsiderationPolicy("policy-v1"))
    assert reassessment.original_lifecycle == candidate.lifecycle
    assert reassessment.current_lifecycle.semantic_assessment == "conflicting"
    assert reassessment.current_lifecycle.validation_eligibility == "ineligible"
    assert reassessment.validation_authorized is False
    assert reassessment.lifecycle_events[0].validation_authorized is False
    assert set(reassessment.lifecycle_events[0].feedback_ids) == {failed.feedback_id, passed.feedback_id}


def test_inconclusive_feedback_does_not_become_negative_security_finding():
    candidate, manifest = _candidate()
    inconclusive, record = _feedback(candidate, manifest)
    # No passing or failed prerequisite check is present in this run.
    assert not any(outcome in {"supported", "contradicted"}
                   for _, outcome, _ in inconclusive.prerequisite_checks)
    ledger = ingest_validation_feedback(inconclusive, record, FeedbackLedger()).ledger
    reassessment = reconsider_candidate(candidate, ledger,
                                        ReconsiderationPolicy("policy-v1"))
    assert reassessment.current_lifecycle.semantic_assessment == candidate.lifecycle.semantic_assessment
    assert reassessment.lifecycle_events[0].reason_codes == ("NO_DECISIVE_NEW_FEEDBACK",)
    assert reassessment.validation_authorized is False


def test_policy_block_persists_until_policy_changes_and_confirmed_not_revalidated():
    candidate, manifest = _candidate()
    feedback, record = _feedback(candidate, manifest, outcome="confirmed", checked=True)
    ledger = ingest_validation_feedback(feedback, record, FeedbackLedger()).ledger
    blocked = reconsider_candidate(candidate, ledger,
        ReconsiderationPolicy("policy-v1", (candidate.candidate_id,)))
    assert blocked.policy_blocked is True
    assert blocked.current_lifecycle.validation_eligibility == "ineligible"
    assert blocked.validation_authorized is False
    confirmed_candidate = replace(candidate, lifecycle=replace(
        candidate.lifecycle, validation_outcome="confirmed"))
    confirmed = reconsider_candidate(confirmed_candidate, ledger,
        ReconsiderationPolicy("policy-v2"))
    assert confirmed.current_lifecycle.validation_outcome == "confirmed"
    assert confirmed.current_lifecycle.validation_eligibility == "ineligible"
    assert confirmed.validation_authorized is False


def test_partial_support_cannot_make_all_evidence_complete():
    candidate, _ = _candidate()
    records = (ValidatorObservation(
        "VO-one", "VR-one", "VF-one", candidate.candidate_id,
        candidate.missing_prerequisites[0], "supported", ("S-final",),
        candidate.observation_ids, (200,), "FP-one", "C-default"),)
    reassessed = reconsider_candidate(candidate, FeedbackLedger(records),
                                      ReconsiderationPolicy("policy-v1"))
    assert reassessed.current_lifecycle.evidence_completeness == "incomplete"
    assert reassessed.current_lifecycle.semantic_assessment == candidate.lifecycle.semantic_assessment
    assert reassessed.current_lifecycle.validation_eligibility == "ineligible"


def test_all_required_support_can_complete_evidence_but_cannot_authorize_validation():
    candidate, _ = _candidate()
    records = tuple(ValidatorObservation(
        f"VO-{index}", "VR-one", "VF-one", candidate.candidate_id,
        prerequisite, "C-default", "supported", ("S-final",), candidate.observation_ids,
        (200,), f"FP-{index}")
        for index, prerequisite in enumerate(candidate.missing_prerequisites))
    reassessed = reconsider_candidate(candidate, FeedbackLedger(records),
                                      ReconsiderationPolicy("policy-v1"))
    assert reassessed.current_lifecycle.evidence_completeness == "sufficient"
    assert reassessed.current_lifecycle.semantic_assessment == "suggested"
    assert reassessed.current_lifecycle.validation_eligibility == "ineligible"
    assert reassessed.validation_authorized is False


def test_one_contradicted_required_prerequisite_blocks_completeness():
    candidate, _ = _candidate()
    records = tuple(ValidatorObservation(
        f"VO-{index}", "VR-one", "VF-one", candidate.candidate_id,
        prerequisite, "C-default", "contradicted" if index == 0 else "supported", ("S-final",),
        candidate.observation_ids, (403,), f"FP-{index}")
        for index, prerequisite in enumerate(candidate.missing_prerequisites))
    reassessed = reconsider_candidate(candidate, FeedbackLedger(records),
                                      ReconsiderationPolicy("policy-v1"))
    assert reassessed.current_lifecycle.evidence_completeness == "incomplete"
    assert reassessed.current_lifecycle.semantic_assessment == candidate.lifecycle.semantic_assessment


def test_persisted_lifecycle_events_are_ordered_and_idempotent():
    candidate, manifest = _candidate()
    feedback, record = _feedback(candidate, manifest, checked=True)
    ledger = ingest_validation_feedback(feedback, record, FeedbackLedger()).ledger
    result = reconsider_candidate(candidate, ledger, ReconsiderationPolicy("policy-v1"))
    first = append_lifecycle_events(LifecycleLedger(), result.lifecycle_events)
    repeated = append_lifecycle_events(first, result.lifecycle_events)
    assert len(first.events) == len(repeated.events) == 1
    assert repeated.events[0] == result.lifecycle_events[0]


def test_unknown_prerequisite_and_unlinked_validator_observation_are_rejected():
    from dataclasses import replace
    import pytest

    candidate, manifest = _candidate()
    feedback, record = _feedback(candidate, manifest, checked=True)
    unknown = replace(feedback, required_prerequisite_ids=feedback.required_prerequisite_ids + ("unknown",),
                      prerequisite_checks=feedback.prerequisite_checks + (("unknown", "not_checked", ()),))
    with pytest.raises(ValueError, match="unknown prerequisite"):
        ingest_validation_feedback(unknown, record, FeedbackLedger())
    unlinked = replace(feedback, prerequisite_checks=tuple(
        (prerequisite, outcome, ("VO-absent",) if ids else ())
        for prerequisite, outcome, ids in feedback.prerequisite_checks))
    with pytest.raises(ValueError, match="absent from run"):
        ingest_validation_feedback(unlinked, record, FeedbackLedger())


def test_different_contexts_are_not_collapsed_into_a_contradiction():
    candidate, _ = _candidate()
    records = (
        ValidatorObservation("VO-a", "VR-a", "VF-a", candidate.candidate_id,
                             "relationship.object_owner", "C-owner", "supported", ("S-final",),
                             candidate.observation_ids, (200,), "FP-a"),
        ValidatorObservation("VO-b", "VR-b", "VF-b", candidate.candidate_id,
                             "relationship.object_owner", "C-actor", "contradicted", ("S-final",),
                             candidate.observation_ids, (403,), "FP-b"),
    )
    result = reconsider_candidate(candidate, FeedbackLedger(records),
                                  ReconsiderationPolicy("policy-v1"))
    assert result.current_lifecycle.semantic_assessment != "conflicting"


def test_prerequisites_split_across_contexts_remain_incomplete():
    candidate, _ = _candidate()
    records = tuple(ValidatorObservation(
        f"VO-split-{index}", f"VR-{index}", f"VF-{index}", candidate.candidate_id,
        prerequisite, "C-A" if index % 2 == 0 else "C-B", "supported", ("S-final",),
        candidate.observation_ids, (200,), f"FP-split-{index}")
        for index, prerequisite in enumerate(candidate.missing_prerequisites))
    result = reconsider_candidate(candidate, FeedbackLedger(records),
                                  ReconsiderationPolicy("policy-v1"))
    assert result.current_lifecycle.evidence_completeness == "incomplete"
    assert result.current_lifecycle.semantic_assessment == candidate.lifecycle.semantic_assessment
    assert result.lifecycle_events[0].assessment_context_id is None


def test_complete_support_in_one_context_survives_partial_other_context():
    candidate, _ = _candidate()
    records = tuple(ValidatorObservation(
        f"VO-compatible-{index}", "VR-one", "VF-one", candidate.candidate_id,
        prerequisite, "C-complete", "supported", ("S-final",),
        candidate.observation_ids, (200,), f"FP-compatible-{index}")
        for index, prerequisite in enumerate(candidate.missing_prerequisites))
    records += (ValidatorObservation(
        "VO-other-context", "VR-two", "VF-two", candidate.candidate_id,
        candidate.missing_prerequisites[0], "C-other", "contradicted", ("S-final",),
        candidate.observation_ids, (403,), "FP-other"),)
    result = reconsider_candidate(candidate, FeedbackLedger(records),
                                  ReconsiderationPolicy("policy-v1"))
    assert result.current_lifecycle.evidence_completeness == "sufficient"
    assert result.current_lifecycle.semantic_assessment == "suggested"
    assert result.lifecycle_events[0].assessment_context_id == "C-complete"


def test_decisive_feedback_requires_observation_reference_but_inconclusive_may_omit_it():
    from dataclasses import replace
    import pytest

    candidate, manifest = _candidate()
    feedback, record = _feedback(candidate, manifest, checked=True)
    missing_ref = replace(feedback, prerequisite_checks=tuple(
        (prerequisite, outcome, ()) if outcome in {"supported", "contradicted"}
        else (prerequisite, outcome, refs)
        for prerequisite, outcome, refs in feedback.prerequisite_checks))
    with pytest.raises(ValueError, match="require validator observation references"):
        ingest_validation_feedback(missing_ref, record, FeedbackLedger())
    inconclusive, record = _feedback(candidate, manifest, outcome="inconclusive", checked=True)
    without_ref = replace(inconclusive, prerequisite_checks=tuple(
        (prerequisite, "inconclusive", ()) if outcome == "inconclusive"
        else (prerequisite, outcome, refs)
        for prerequisite, outcome, refs in inconclusive.prerequisite_checks))
    assert ingest_validation_feedback(without_ref, record, FeedbackLedger()).ledger.observations

