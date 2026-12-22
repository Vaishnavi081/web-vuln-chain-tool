"""Restricted manual lab bridge from passive candidates to controlled validation.

This path never turns a generated candidate into an automatically eligible one.
It accepts a separately reviewed Hypothesis for a loopback lab only.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from copy import deepcopy
from urllib.parse import urljoin, urlsplit

from config.scope import ScopeContract
from evidence.candidates import CandidateLifecycle, CandidateProposal, analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.handoff import (ValidationFeedback, ValidationHandoffManifest,
                              build_handoff_manifest, feedback_from_run_record)
from evidence.records import OperationInventory
from evidence.relationships import ResourceRelationshipModel
from reasoning.hypothesis import Hypothesis
from validation.validator import validate_hypothesis
from web_chain_cli.candidate_execution import _safe_run_record


_ALLOWED_METHODS = {"GET", "HEAD", "POST"}
_MAX_LAB_REQUESTS = 20


@dataclass(frozen=True)
class LabValidationResult:
    candidate_id: str
    manifest: ValidationHandoffManifest
    manual_review_override: bool
    validator_run_record: dict
    feedback: ValidationFeedback
    reassessed_lifecycle: CandidateLifecycle
    passive_diagnostics_changed: bool


def _same_origin(left: str, right: str) -> bool:
    a, b = urlsplit(left), urlsplit(right)
    return (a.scheme.lower(), a.hostname, a.port or (443 if a.scheme == "https" else 80)) == (
        b.scheme.lower(), b.hostname, b.port or (443 if b.scheme == "https" else 80))


def _route_matches(template: str, path: str) -> bool:
    expected = template.split("/")
    actual = path.split("/")
    if len(expected) != len(actual):
        return False
    return all((bool(value) if part.startswith("{") and part.endswith("}") else part == value)
               for part, value in zip(expected, actual))


def _preflight(candidate: CandidateProposal, inventory: OperationInventory,
               hypothesis: Hypothesis, base_url: str, scope: ScopeContract,
               approve_step) -> ValidationHandoffManifest:
    manifest = build_handoff_manifest(candidate, inventory)
    if not isinstance(hypothesis, Hypothesis):
        raise TypeError("manual lab handoff requires a reviewed Hypothesis")
    if not isinstance(scope, ScopeContract) or not callable(approve_step):
        raise ValueError("bounded scope and per-step approval are required")
    target = urlsplit(base_url)
    if (target.scheme != "http" or target.hostname not in {"127.0.0.1", "::1"}
            or target.username or target.password or target.query or target.fragment
            or target.path not in {"", "/"}):
        raise ValueError("restricted integration accepts only an HTTP loopback lab origin")
    if (scope.max_total_http_requests is None
            or not 1 <= scope.max_total_http_requests <= _MAX_LAB_REQUESTS
            or scope.requests_per_second is None or not 0 < scope.requests_per_second <= 5
            or scope.kill_switch_file is None):
        raise ValueError("lab scope needs bounded requests, rate, and kill switch")
    if len(scope.allowed_origins) != 1:
        raise ValueError("lab scope must contain exactly one origin")
    scope.check_url(base_url)
    scope.check_active()
    if (getattr(hypothesis, "candidate_id", None) != candidate.candidate_id
            or hypothesis.chain_type != candidate.family):
        raise ValueError("reviewed hypothesis does not match candidate identity and family")
    review = hypothesis.human_review
    if (not isinstance(review, dict)
            or review.get("status") not in {"approved", "approved_edited"}
            or review.get("action") not in {"approve", "edit"}
            or review.get("lab_controls") != {"authorized": True, "non_destructive": True}):
        raise ValueError("explicit manual lab review is required")
    lineage = [item for item in hypothesis.findings_used if isinstance(item, dict)
               and item.get("candidate_id") == candidate.candidate_id
               and tuple(item.get("observation_ids", ())) == candidate.observation_ids]
    if not lineage:
        raise ValueError("reviewed hypothesis lacks original observation lineage")
    if not isinstance(hypothesis.steps, list) or not 1 <= len(hypothesis.steps) <= 8:
        raise ValueError("lab recipe needs one to eight reviewed steps")
    operations = {item.operation_id: item for item in inventory.operations}
    candidate_operations = {operation_id for _, operation_id in candidate.operation_roles}
    bound_operations = set()
    for step in hypothesis.steps:
        if (not isinstance(step, dict) or step.get("action") is not None
                or step.get("alternatives") is not None):
            raise ValueError("lab recipe contains an unsupported action")
        method, path = step.get("method"), step.get("path")
        if (method not in _ALLOWED_METHODS or not isinstance(path, str)
                or not path.startswith("/") or path.startswith("//")
                or urlsplit(path).query or urlsplit(path).fragment
                or "%" in path or "\\" in path
                or any(part in {".", ".."} for part in path.split("/"))
                or any(char.isspace() or ord(char) < 32 for char in path)):
            raise ValueError("lab recipe contains an unsupported method or path")
        url = urljoin(base_url, path)
        scope.check_url(url)
        matching = [item for item in inventory.operations
                    if item.method == method and _same_origin(item.origin, base_url)
                    and _route_matches(item.route_template, path)]
        if len(matching) != 1:
            raise ValueError("every lab step must bind one inventoried operation")
        bound_operations.add(matching[0].operation_id)
    if not candidate_operations <= bound_operations:
        raise ValueError("reviewed recipe omits a candidate operation")
    if any(not _same_origin(operations[item].origin, base_url) for item in candidate_operations):
        raise ValueError("candidate operations do not belong to the lab target")
    if candidate.lifecycle.semantic_assessment == "conflicting":
        raise ValueError("conflicting candidate relationships cannot enter lab validation")
    return manifest


def run_reviewed_lab_candidate(
        candidate: CandidateProposal, inventory: OperationInventory,
        hypothesis: Hypothesis, base_url: str, *, scope: ScopeContract, approve_step,
        relationships: ResourceRelationshipModel | None = None,
) -> LabValidationResult:
    """Validate a manually reviewed lab recipe and keep feedback separate.

    The manual path is an explicit override of automatic ineligibility. It does
    not change the candidate's pre-validation lifecycle or its original claim.
    """
    manifest = _preflight(candidate, inventory, hypothesis, base_url, scope, approve_step)
    if candidate.resource_relationship.status != "unknown" and relationships is None:
        raise ValueError("resource relationship model used by candidate is required")
    initial = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), relationships)
    initial_candidate = next((item for item in initial.proposals
                              if item.candidate_id == candidate.candidate_id), None)
    if (initial_candidate is None or initial_candidate.lifecycle != candidate.lifecycle
            or initial_candidate.resource_relationship != candidate.resource_relationship):
        raise ValueError("candidate assessment changed before lab validation")
    execution_hypothesis = deepcopy(hypothesis)
    before_count = scope.request_count()
    execution_hypothesis.react_trace.append({
        "event": "passive_candidate_handoff", "candidate_id": candidate.candidate_id,
        "observation_ids": list(candidate.observation_ids),
        "automatic_eligibility": False, "manual_lab_review": True,
    })
    validate_hypothesis(execution_hypothesis, base_url, scope=scope,
                        approve_step=approve_step)
    request_made = scope.request_count() > before_count
    record = _safe_run_record(candidate.candidate_id, execution_hypothesis,
                              request_made=request_made)
    feedback = feedback_from_run_record(record, manifest)
    reassessed = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), relationships)
    current = next((item for item in reassessed.proposals
                    if item.candidate_id == candidate.candidate_id), None)
    if current is None:
        raise ValueError("candidate disappeared during passive reassessment")
    post_lifecycle = replace(current.lifecycle,
                             validation_outcome=feedback.validation_outcome)
    return LabValidationResult(
        candidate.candidate_id, manifest, True, record, feedback, post_lifecycle,
        current.lifecycle != candidate.lifecycle,
    )
