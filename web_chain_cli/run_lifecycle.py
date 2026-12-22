"""Coordinate saved evidence, candidate generation, Tier A gates, and validation."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from uuid import uuid4

from config.scope import ScopeContract, ScopeViolation
from config.redaction import redact_sensitive_text
from validation.validator import validate_hypothesis
from web_chain_cli.candidate_execution import (
    _safe_run_record,
    approve_tier_a_candidate_step,
    candidate_to_hypothesis,
    prepare_tier_a_auto_approval,
)
from web_chain_cli.candidate_replay import replay_saved_candidate_response
from web_chain_cli.candidate_tests import REVIEW_TIER_POLICY_VERSION, generate_candidate_tests


def run_lifecycle(evidence_input: dict, *, saved_response: str | None = None,
                  execute_tier_a: bool = False,
                  scope: ScopeContract | None = None) -> dict:
    """Run the lifecycle from saved evidence through optional Tier A validation.

    A saved response keeps generation offline. Live validation requires the
    caller to pass an explicit scope contract. Candidates below Tier A remain
    unexecuted for human review.
    """
    if not isinstance(evidence_input, dict):
        raise ValueError("evidence_input must be a JSON object")
    dataset_id = evidence_input.get("dataset_id")
    target = evidence_input.get("target_origin")
    evidence = evidence_input.get("evidence")
    findings = evidence_input.get("findings")
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise ValueError("evidence input requires dataset_id")
    if not isinstance(target, str) or not target.startswith(("http://", "https://")):
        raise ValueError("evidence input requires an HTTP(S) target_origin")
    if not isinstance(evidence, dict) or evidence.get("dataset_id") != dataset_id:
        raise ValueError("evidence input dataset does not match its evidence bundle")
    if not isinstance(findings, list):
        raise ValueError("evidence input requires a findings list")
    if type(execute_tier_a) is not bool:
        raise ValueError("execute_tier_a must be a boolean")
    if execute_tier_a and not isinstance(scope, ScopeContract):
        raise ValueError("live Tier A execution requires an explicit scope contract")
    if scope is None:
        scope = ScopeContract.for_target(target)
    scope.check_active()
    scope.check_url(target)

    evidence_bytes = json.dumps(
        evidence_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    if saved_response is None:
        candidate_document = generate_candidate_tests(
            findings, evidence, base_url=target, scope=scope,
        )
        candidate_source = "configured_provider"
    else:
        candidate_document = replay_saved_candidate_response(
            saved_response, evidence_input, scope=scope,
        )
        candidate_source = "saved_response"

    candidates = candidate_document.get("candidates", [])
    events = []
    validation_results = []
    ready_tier_a = sum(
        isinstance(candidate, dict)
        and candidate.get("review_tier") == "A"
        and isinstance(candidate.get("review_gate"), dict)
        and candidate["review_gate"].get("recipe_ready_for_validation_review") is True
        for candidate in candidates
    )
    if execute_tier_a:
        for candidate in candidates:
            if not isinstance(candidate, dict) or candidate.get("review_tier") != "A":
                continue
            hypothesis = candidate_to_hypothesis(candidate)
            run = candidate_document.get("run")
            policy_version = run.get("review_tier_policy_version") if isinstance(run, dict) else None
            approved = prepare_tier_a_auto_approval(
                candidate, hypothesis, target, scope, policy_version, events,
            )
            if not approved:
                held = next((event for event in reversed(events)
                             if event.get("kind") == "tier_a_auto_approval"
                             and event.get("candidate_id") == candidate.get("candidate_id")), {})
                candidate["review_status"] = "held_for_manual_review"
                candidate["review_metadata"] = {
                    "decision": "hold",
                    "reason_code": held.get("reason_code", "tier_a_preflight_failed"),
                    "review_tier_policy_version": policy_version,
                }
                continue

            def approve_step(current, step_index, step):
                return approve_tier_a_candidate_step(
                    current, step_index, step, target, events, scope,
                )

            validator_error = None
            try:
                validate_hypothesis(
                    hypothesis, target, scope=scope, approve_step=approve_step,
                )
            except Exception as exc:
                validator_error = type(exc).__name__
                hypothesis.status = "inconclusive"
                hypothesis.validation_reason = "validator_exception:" + validator_error
            request_made = any(
                isinstance(item, dict)
                and isinstance(item.get("method"), str)
                and type(item.get("status_code")) is int
                and 100 <= item["status_code"] <= 599
                for item in hypothesis.evidence
            )
            record = _safe_run_record(
                candidate["candidate_id"], hypothesis, request_made=request_made,
            )
            if validator_error:
                record["validator_error_type"] = validator_error
            validation_results.append(record)
            review = hypothesis.human_review if isinstance(hypothesis.human_review, dict) else {}
            candidate["review_status"] = review.get("status", "unreviewed")
            candidate["review_metadata"] = {
                "reviewer": "tier_a_auto_policy",
                "reviewed_at": review.get("reviewed_at"),
                "decision": review.get("action"),
                "reason_code": review.get("reason_code"),
                "review_tier_policy_version": review.get("review_tier_policy_version"),
            }
            candidate["validation_outcome"] = hypothesis.status

    rejected_count = 0
    partial_count = 0
    parse_summary = candidate_document.get("candidate_parse_summary")
    if isinstance(parse_summary, dict):
        rejected_count = parse_summary.get("rejected_candidate_count", 0)
        partial_count = parse_summary.get("partial_candidate_count", 0)
    stages = [
        {"name": "capture_input", "status": "loaded_saved_evidence"},
        {"name": "candidate_generation", "status": candidate_document.get("status", "unknown"),
         "source": candidate_source},
        {"name": "candidate_audit", "status": "completed",
         "accepted_count": len(candidates), "rejected_count": rejected_count,
         "partial_count": partial_count},
        {"name": "tier_a_preflight", "status": "completed",
         "ready_count": ready_tier_a,
         "execution_requested": execute_tier_a},
        {"name": "validation", "status": "completed" if execute_tier_a else "skipped",
         "reason": None if execute_tier_a else "execute_tier_a_not_requested",
         "candidate_count": len(validation_results)},
    ]
    return {
        "schema_version": 1,
        "run_id": str(uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset_id": dataset_id,
        "target_origin": target,
        "evidence_input_sha256": sha256(evidence_bytes).hexdigest(),
        "tier_policy_version": REVIEW_TIER_POLICY_VERSION,
        "stages": stages,
        "candidate_run": candidate_document,
        "validation_results": validation_results,
        "review_events": events,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("evidence_input", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--response", type=Path,
                        help="saved model response to replay without calling a provider")
    parser.add_argument("--execute-tier-a", action="store_true",
                        help="run eligible Tier A recipes; requires an explicit scope file")
    parser.add_argument("--scope", type=Path,
                        help="scope contract required for live Tier A execution")
    args = parser.parse_args(argv)
    if args.execute_tier_a and args.scope is None:
        parser.error("--execute-tier-a requires --scope")
    try:
        input_bytes = args.evidence_input.read_bytes()
        evidence_input = json.loads(input_bytes.decode("utf-8-sig"))
        scope = ScopeContract.load(args.scope) if args.scope is not None else None
        saved_response = (args.response.read_text(encoding="utf-8-sig")
                          if args.response is not None else None)
        result = run_lifecycle(
            evidence_input, saved_response=saved_response,
            execute_tier_a=args.execute_tier_a, scope=scope,
        )
        result["evidence_input_file_sha256"] = sha256(input_bytes).hexdigest()
        if args.response is not None:
            response_bytes = args.response.read_bytes()
            result["saved_response_file_sha256"] = sha256(response_bytes).hexdigest()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=True)
            stream.write("\n")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, ScopeViolation) as exc:
        safe = redact_sensitive_text(str(exc), limit=240)
        parser.error(safe)
    print(json.dumps({
        "status": "complete",
        "run_id": result["run_id"],
        "dataset_id": result["dataset_id"],
        "candidate_count": result["candidate_run"].get("candidate_count", 0),
        "validation_count": len(result["validation_results"]),
        "output": str(args.output),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
