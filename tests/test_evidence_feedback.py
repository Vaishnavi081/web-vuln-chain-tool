"""Feedback ingestion stays append-only, deterministic, and non-authorizing."""

from dataclasses import replace

from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.feedback import (FeedbackLedger, ReconsiderationPolicy,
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
              "observations": [{"request_completed": True, "status_code": 403,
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

