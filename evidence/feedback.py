"""Append-only validator feedback ingestion and deterministic reconsideration."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json

from evidence.candidates import CandidateLifecycle, CandidateProposal
from evidence.handoff import ValidationFeedback


_PREREQUISITE_OUTCOMES = {"supported", "contradicted", "inconclusive", "not_checked"}


@dataclass(frozen=True)
class ValidatorObservation:
    observation_id: str
    run_id: str
    feedback_id: str
    candidate_id: str
    prerequisite_id: str
    outcome: str
    validator_step_ids: tuple[str, ...]
    source_observation_ids: tuple[str, ...]
    status_codes: tuple[int, ...]
    content_fingerprint: str


@dataclass(frozen=True)
class FeedbackLedger:
    observations: tuple[ValidatorObservation, ...] = ()


@dataclass(frozen=True)
class FeedbackReconciliation:
    ledger: FeedbackLedger
    added_observation_ids: tuple[str, ...]
    duplicate_observation_ids: tuple[str, ...]
    conflicting_observation_ids: tuple[str, ...]


@dataclass(frozen=True)
class ReconsiderationPolicy:
    policy_id: str
    blocked_candidate_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class LifecycleEvent:
    event_id: str
    candidate_id: str
    prior_lifecycle: CandidateLifecycle
    new_lifecycle: CandidateLifecycle
    feedback_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    policy_id: str
    validation_authorized: bool = False


@dataclass(frozen=True)
class CandidateReassessment:
    original_candidate_id: str
    original_lifecycle: CandidateLifecycle
    current_lifecycle: CandidateLifecycle
    lifecycle_events: tuple[LifecycleEvent, ...]
    policy_blocked: bool
    validation_authorized: bool = False


def _identifier(prefix: str, value) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return prefix + sha256(encoded).hexdigest()[:16]


def ingest_validation_feedback(feedback: ValidationFeedback, run_record: dict,
                               ledger: FeedbackLedger) -> FeedbackReconciliation:
    """Turn sanitized step records into separate append-only observations."""
    if not isinstance(feedback, ValidationFeedback) or not isinstance(ledger, FeedbackLedger):
        raise TypeError("typed feedback and ledger are required")
    if not isinstance(run_record, dict) or run_record.get("candidate_id") != feedback.candidate_id:
        raise ValueError("run record does not match feedback candidate")
    if not isinstance(run_record.get("created_at"), str) or not run_record["created_at"]:
        raise ValueError("run record needs a stable creation time")
    steps = run_record.get("observations")
    if not isinstance(steps, list) or any(not isinstance(item, dict) for item in steps):
        raise ValueError("run record needs sanitized observation objects")
    if any(type(item.get("request_completed")) is not bool for item in steps):
        raise ValueError("run observations must state request completion")
    step_ids = tuple(f"S{index}" for index, _ in enumerate(steps, 1))
    statuses = tuple(item["status_code"] for item in steps
                     if type(item.get("status_code")) is int
                     and 100 <= item["status_code"] <= 599)
    check_map = {prereq: (outcome, ids)
                 for prereq, outcome, ids in feedback.prerequisite_checks}
    records = []
    for prerequisite in sorted(check_map):
        outcome, source_ids = check_map[prerequisite]
        if outcome not in _PREREQUISITE_OUTCOMES:
            raise ValueError("feedback has an unsupported prerequisite outcome")
        content = [feedback.run_id, feedback.feedback_id, feedback.candidate_id,
                   prerequisite, outcome, step_ids, source_ids, statuses]
        observation_id = (source_ids[0] if len(source_ids) == 1
                          and isinstance(source_ids[0], str)
                          and source_ids[0].startswith("VO-")
                          else _identifier("VO-", content))
        fingerprint = _identifier("FP-", content[3:])
        records.append(ValidatorObservation(
            observation_id, feedback.run_id, feedback.feedback_id, feedback.candidate_id,
            prerequisite, outcome, step_ids, tuple(sorted(set(source_ids))), statuses,
            fingerprint,
        ))
    existing_by_id = {item.observation_id: item for item in ledger.observations}
    existing_by_claim: dict[tuple[str, str, str], list[ValidatorObservation]] = {}
    for item in ledger.observations:
        existing_by_claim.setdefault((item.candidate_id, item.prerequisite_id, item.run_id), []).append(item)
    added, duplicates, conflicts = [], [], []
    for item in records:
        previous = existing_by_id.get(item.observation_id)
        if previous == item:
            duplicates.append(item.observation_id)
            continue
        if previous is not None:
            raise ValueError("feedback observation ID collision")
        siblings = existing_by_claim.get((item.candidate_id, item.prerequisite_id, item.run_id), [])
        if any(old.outcome != item.outcome for old in siblings):
            conflicts.extend(old.observation_id for old in siblings)
            conflicts.append(item.observation_id)
        existing_by_id[item.observation_id] = item
        existing_by_claim.setdefault((item.candidate_id, item.prerequisite_id, item.run_id), []).append(item)
        added.append(item.observation_id)
    combined = tuple(sorted(existing_by_id.values(), key=lambda item: item.observation_id))
    return FeedbackReconciliation(FeedbackLedger(combined), tuple(sorted(added)),
                                  tuple(sorted(duplicates)), tuple(sorted(set(conflicts))))


def reconsider_candidate(candidate: CandidateProposal, feedback: FeedbackLedger,
                         policy: ReconsiderationPolicy) -> CandidateReassessment:
    """Append an auditable assessment event without authorizing a new run."""
    if not isinstance(candidate, CandidateProposal):
        raise TypeError("candidate proposal is required")
    if not isinstance(policy, ReconsiderationPolicy) or not policy.policy_id:
        raise ValueError("named reconsideration policy is required")
    relevant = tuple(item for item in feedback.observations
                     if item.candidate_id == candidate.candidate_id)
    grouped: dict[str, set[str]] = {}
    for item in relevant:
        grouped.setdefault(item.prerequisite_id, set()).add(item.outcome)
    contradictory = any({"supported", "contradicted"} <= outcomes for outcomes in grouped.values())
    if contradictory:
        semantic, reasons = "conflicting", ("FEEDBACK_CONTRADICTS_ACROSS_RUNS",)
    elif any("supported" in outcomes for outcomes in grouped.values()):
        semantic, reasons = "suggested", ("VALIDATOR_FEEDBACK_ADDED",)
    elif any("inconclusive" in outcomes for outcomes in grouped.values()):
        semantic, reasons = candidate.lifecycle.semantic_assessment, ("VALIDATION_INCONCLUSIVE",)
    else:
        semantic, reasons = candidate.lifecycle.semantic_assessment, ("NO_DECISIVE_NEW_FEEDBACK",)
    blocked = candidate.candidate_id in policy.blocked_candidate_ids
    if blocked:
        reasons += ("RECONSIDERATION_POLICY_BLOCKED",)
    new = CandidateLifecycle(
        candidate.lifecycle.structural_assessment, semantic,
        "sufficient" if any("supported" in outcomes for outcomes in grouped.values())
        and not contradictory else candidate.lifecycle.evidence_completeness,
        "ineligible", candidate.lifecycle.validation_outcome,
    )
    if new == candidate.lifecycle and not blocked and not relevant:
        return CandidateReassessment(candidate.candidate_id, candidate.lifecycle, new, (), False)
    event_content = [candidate.candidate_id, candidate.lifecycle, new,
                     sorted({item.feedback_id for item in relevant}), policy.policy_id, reasons]
    event = LifecycleEvent(
        _identifier("LE-", event_content), candidate.candidate_id,
        candidate.lifecycle, new, tuple(sorted({item.feedback_id for item in relevant})),
        reasons, policy.policy_id, False,
    )
    return CandidateReassessment(candidate.candidate_id, candidate.lifecycle, new,
                                 (event,), blocked, False)
