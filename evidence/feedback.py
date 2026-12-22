"""Append-only validator feedback ingestion and deterministic reconsideration."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re

from evidence.candidates import CandidateLifecycle, CandidateProposal
from evidence.handoff import ValidationFeedback


_PREREQUISITE_OUTCOMES = {"supported", "contradicted", "inconclusive", "not_checked"}
_CONTEXT_ID = re.compile(r"C-[A-Za-z0-9_-]{1,64}\Z")
_KNOWN_PREREQUISITES = {
    "operation.protected", "relationship.registration_to_session",
    "relationship.distinct_principals", "relationship.object_owner",
    "effect.final_confirmation",
}


@dataclass(frozen=True)
class ValidatorObservation:
    observation_id: str
    run_id: str
    feedback_id: str
    candidate_id: str
    prerequisite_id: str
    context_id: str
    outcome: str
    validator_step_ids: tuple[str, ...]
    source_observation_ids: tuple[str, ...]
    status_codes: tuple[int, ...]
    content_fingerprint: str


@dataclass(frozen=True)
class FeedbackLedger:
    observations: tuple[ValidatorObservation, ...] = ()


@dataclass(frozen=True)
class LifecycleLedger:
    events: tuple[LifecycleEvent, ...] = ()


@dataclass(frozen=True)
class FeedbackReconciliation:
    ledger: FeedbackLedger
    added_observation_ids: tuple[str, ...]
    duplicate_observation_ids: tuple[str, ...]
    conflicting_observation_ids: tuple[str, ...]
    cross_run_contradictory_observation_ids: tuple[str, ...]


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
    assessment_context_id: str | None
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
    step_ids = tuple(item.get("step_id") for item in steps)
    if any(not isinstance(item, str) or not item or len(item) > 80 for item in step_ids):
        raise ValueError("run observations need stable validator step IDs")
    if len(set(step_ids)) != len(step_ids):
        raise ValueError("run observation step IDs must be unique")
    known_validator_ids = {
        _identifier("VO-", [feedback.run_id, step_id, step.get("status_code"),
                            step["confirmation_ok"]])
        for step_id, step in zip(step_ids, steps)
        if type(step.get("confirmation_ok")) is bool
    }
    context_id = run_record.get("validation_context_id", "C-default")
    if not isinstance(context_id, str) or not _CONTEXT_ID.fullmatch(context_id):
        raise ValueError("run record has an invalid validation context ID")
    statuses = tuple(item["status_code"] for item in steps
                     if type(item.get("status_code")) is int
                     and 100 <= item["status_code"] <= 599)
    check_map = {prereq: (outcome, ids)
                 for prereq, outcome, ids in feedback.prerequisite_checks}
    if len(check_map) != len(feedback.prerequisite_checks):
        raise ValueError("feedback repeats a prerequisite check")
    records = []
    for prerequisite in sorted(check_map):
        outcome, source_ids = check_map[prerequisite]
        if prerequisite not in _KNOWN_PREREQUISITES:
            raise ValueError("feedback names an unknown prerequisite")
        if prerequisite not in feedback.required_prerequisite_ids:
            raise ValueError("feedback names an unknown prerequisite")
        if not set(source_ids) <= known_validator_ids:
            raise ValueError("feedback references validator observations absent from run")
        if outcome not in _PREREQUISITE_OUTCOMES:
            raise ValueError("feedback has an unsupported prerequisite outcome")
        if outcome in {"supported", "contradicted"} and not source_ids:
            raise ValueError("decisive prerequisite outcomes require validator observation references")
        if outcome == "not_checked" and source_ids:
            raise ValueError("unchecked prerequisite cannot cite validator observations")
        if any(not isinstance(item, str) for item in source_ids):
            raise ValueError("validator observation references must be strings")
        content = [feedback.run_id, feedback.feedback_id, feedback.candidate_id,
                   prerequisite, context_id, outcome, step_ids, source_ids, statuses]
        observation_id = (source_ids[0] if len(source_ids) == 1
                          and isinstance(source_ids[0], str)
                          and source_ids[0].startswith("VO-")
                          else _identifier("VO-", content))
        fingerprint = _identifier("FP-", content[3:])
        records.append(ValidatorObservation(
            observation_id, feedback.run_id, feedback.feedback_id, feedback.candidate_id,
            prerequisite, context_id, outcome, step_ids, tuple(sorted(set(source_ids))), statuses,
            fingerprint,
        ))
    existing_by_id = {item.observation_id: item for item in ledger.observations}
    existing_by_claim: dict[tuple[str, str, str, str], list[ValidatorObservation]] = {}
    for item in ledger.observations:
        existing_by_claim.setdefault((item.candidate_id, item.prerequisite_id,
                                      item.context_id, item.run_id), []).append(item)
    added, duplicates, conflicts = [], [], []
    for item in records:
        previous = existing_by_id.get(item.observation_id)
        if previous == item:
            duplicates.append(item.observation_id)
            continue
        if previous is not None:
            raise ValueError("feedback observation ID collision")
        siblings = existing_by_claim.get((item.candidate_id, item.prerequisite_id,
                                          item.context_id, item.run_id), [])
        if any(old.outcome != item.outcome for old in siblings):
            conflicts.extend(old.observation_id for old in siblings)
            conflicts.append(item.observation_id)
        existing_by_id[item.observation_id] = item
        existing_by_claim.setdefault((item.candidate_id, item.prerequisite_id,
                                      item.context_id, item.run_id), []).append(item)
        added.append(item.observation_id)
    combined = tuple(sorted(existing_by_id.values(), key=lambda item: item.observation_id))
    by_condition: dict[tuple[str, str, str], list[ValidatorObservation]] = {}
    for item in combined:
        if item.outcome in {"supported", "contradicted"}:
            by_condition.setdefault((item.candidate_id, item.prerequisite_id,
                                     item.context_id), []).append(item)
    cross_run = set()
    for items in by_condition.values():
        outcomes = {item.outcome for item in items}
        runs = {item.run_id for item in items}
        if {"supported", "contradicted"} <= outcomes and len(runs) > 1:
            cross_run.update(item.observation_id for item in items)
    return FeedbackReconciliation(FeedbackLedger(combined), tuple(sorted(added)),
                                  tuple(sorted(duplicates)), tuple(sorted(set(conflicts))),
                                  tuple(sorted(cross_run)))


def reconsider_candidate(candidate: CandidateProposal, feedback: FeedbackLedger,
                         policy: ReconsiderationPolicy) -> CandidateReassessment:
    """Append an auditable assessment event without authorizing a new run."""
    if not isinstance(candidate, CandidateProposal):
        raise TypeError("candidate proposal is required")
    if not isinstance(policy, ReconsiderationPolicy) or not policy.policy_id:
        raise ValueError("named reconsideration policy is required")
    relevant = tuple(item for item in feedback.observations
                     if item.candidate_id == candidate.candidate_id)
    grouped: dict[tuple[str, str], set[str]] = {}
    for item in relevant:
        grouped.setdefault((item.prerequisite_id, item.context_id), set()).add(item.outcome)
    contradictory = any({"supported", "contradicted"} <= outcomes for outcomes in grouped.values())
    complete_contexts = tuple(sorted(
        context_id for context_id in {item.context_id for item in relevant}
        if candidate.missing_prerequisites
        and all(any(item.prerequisite_id == prerequisite
                    and item.context_id == context_id and item.outcome == "supported"
                    for item in relevant)
                for prerequisite in candidate.missing_prerequisites)
        and not any(item.context_id == context_id and item.outcome == "contradicted"
                    for item in relevant)
    ))
    if contradictory:
        semantic, reasons = "conflicting", ("FEEDBACK_CONTRADICTS_ACROSS_RUNS",)
    elif complete_contexts:
        semantic, reasons = "suggested", ("VALIDATOR_FEEDBACK_ADDED",)
    elif any(item.outcome == "supported" for item in relevant):
        semantic, reasons = candidate.lifecycle.semantic_assessment, ("PARTIAL_PREREQUISITE_SUPPORT",)
    elif any("inconclusive" in outcomes for outcomes in grouped.values()):
        semantic, reasons = candidate.lifecycle.semantic_assessment, ("VALIDATION_INCONCLUSIVE",)
    else:
        semantic, reasons = candidate.lifecycle.semantic_assessment, ("NO_DECISIVE_NEW_FEEDBACK",)
    blocked = candidate.candidate_id in policy.blocked_candidate_ids
    if blocked:
        reasons += ("RECONSIDERATION_POLICY_BLOCKED",)
    new = CandidateLifecycle(
        candidate.lifecycle.structural_assessment, semantic,
        "sufficient" if complete_contexts
        else candidate.lifecycle.evidence_completeness,
        "ineligible", candidate.lifecycle.validation_outcome,
    )
    if new == candidate.lifecycle and not blocked and not relevant:
        return CandidateReassessment(candidate.candidate_id, candidate.lifecycle, new, (), False)
    assessment_context = complete_contexts[0] if complete_contexts else None
    event_content = [candidate.candidate_id, candidate.lifecycle, new,
                     sorted({item.feedback_id for item in relevant}), policy.policy_id,
                     assessment_context, reasons]
    event = LifecycleEvent(
        _identifier("LE-", event_content), candidate.candidate_id,
        candidate.lifecycle, new, tuple(sorted({item.feedback_id for item in relevant})),
        reasons, policy.policy_id, assessment_context, False,
    )
    return CandidateReassessment(candidate.candidate_id, candidate.lifecycle, new,
                                 (event,), blocked, False)


def append_lifecycle_events(ledger: LifecycleLedger,
                            events: tuple[LifecycleEvent, ...]) -> LifecycleLedger:
    """Persist events by deterministic ID while preserving append order."""
    if not isinstance(ledger, LifecycleLedger):
        raise TypeError("lifecycle ledger is required")
    by_id = {item.event_id: item for item in ledger.events}
    ordered = list(ledger.events)
    for event in events:
        previous = by_id.get(event.event_id)
        if previous == event:
            continue
        if previous is not None:
            raise ValueError("lifecycle event ID collision")
        by_id[event.event_id] = event
        ordered.append(event)
    return LifecycleLedger(tuple(ordered))
