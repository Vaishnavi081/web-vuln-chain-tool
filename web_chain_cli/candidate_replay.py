"""Replay saved candidate responses through the current local recipe audit."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path

from config.scope import ScopeContract
from web_chain_cli.annotation_eval import digest
from web_chain_cli.candidate_tests import (
    REVIEW_TIER_POLICY_VERSION,
    _generation_error_detail,
    _response_shape_diagnostic,
    parse_candidate_test_response,
)


def replay_saved_candidate_response(response_text: str, evidence_input: dict,
                                   *, scope: ScopeContract | None = None) -> dict:
    """Re-parse a saved response locally, preserving per-candidate failures.

    The raw response is hashed for provenance and omitted from the returned
    document. This function never calls a provider or target.
    """
    if not isinstance(response_text, str):
        raise ValueError("saved response must be text")
    if not isinstance(evidence_input, dict):
        raise ValueError("evidence input must be a JSON object")
    evidence = evidence_input.get("evidence")
    findings = evidence_input.get("findings")
    base_url = evidence_input.get("target_origin")
    dataset_id = evidence_input.get("dataset_id")
    if not isinstance(evidence, dict) or not isinstance(findings, list):
        raise ValueError("evidence input requires evidence and findings")
    if evidence.get("dataset_id") != dataset_id:
        raise ValueError("evidence input dataset IDs do not match")
    if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
        raise ValueError("evidence input requires an HTTP(S) target_origin")
    if scope is None:
        scope = ScopeContract.for_target(base_url)
    elif not isinstance(scope, ScopeContract):
        raise ValueError("scope must be a ScopeContract")
    scope.check_url(base_url)
    response_bytes = response_text.encode("utf-8", errors="replace")
    response_hash = sha256(response_bytes).hexdigest()
    response_diagnostic = _response_shape_diagnostic(response_text)
    try:
        parsed = parse_candidate_test_response(
            response_text, findings, evidence, scope, base_url, allow_partial=True,
        )
        candidates = parsed["candidates"]
        rejected = parsed["rejected_candidate_diagnostics"]
        partials = parsed["partial_candidate_diagnostics"]
        parse_summary = {
            "response_candidate_count": parsed["response_candidate_count"],
            "accepted_candidate_count": len(candidates),
            "rejected_candidate_count": len(rejected),
            "rejected_candidate_diagnostics": rejected,
            "partial_candidate_count": len(partials),
            "partial_candidate_diagnostics": partials,
        }
        errors = []
        error_details = []
    except Exception as exc:
        candidates = []
        errors = [type(exc).__name__]
        error_details = [_generation_error_detail(exc)]
        parse_summary = {
            "response_candidate_count": response_diagnostic.get("candidate_count"),
            "accepted_candidate_count": 0,
            "rejected_candidate_count": 0,
            "rejected_candidate_diagnostics": [],
            "partial_candidate_count": 0,
            "partial_candidate_diagnostics": [],
        }
    if not errors and parse_summary["rejected_candidate_count"] and not candidates:
        errors = ["ValueError"]
        error_details = [{
            "type": "ValueError",
            "category": "response_or_recipe_parse",
            "http_status": None,
            "message": "all candidate records failed local validation",
        }]
    status = (
        "failed" if errors
        else "partial" if (parse_summary["rejected_candidate_count"]
                            or parse_summary["partial_candidate_count"])
        else "replayed"
    )
    tier_counts = {tier: sum(item.get("review_tier") == tier for item in candidates)
                   for tier in ("A", "B", "C")}
    ready_count = sum(
        isinstance(item.get("review_gate"), dict)
        and item["review_gate"].get("recipe_ready_for_validation_review") is True
        for item in candidates
    )
    return {
        "schema_version": 2,
        "dataset_id": dataset_id,
        "evidence_sha256": digest(evidence),
        "run": {
            "kind": "offline_response_replay",
            "model": "unknown_saved_response",
            "model_provenance": "saved response; no provider call",
            "review_tier_policy_version": REVIEW_TIER_POLICY_VERSION,
            "response_sha256": response_hash,
            "attempts": 0,
        },
        "status": status,
        "generation_errors": errors,
        "generation_error_details": error_details,
        "response_diagnostic": response_diagnostic,
        "candidate_parse_summary": parse_summary,
        "candidate_count": len(candidates),
        "review_tier_counts": tier_counts,
        "tier_a_rate": tier_counts["A"] / len(candidates) if candidates else None,
        "recipe_ready_for_validation_review_count": ready_count,
        "recipe_ready_for_validation_review_rate": (
            ready_count / len(candidates) if candidates else None
        ),
        "candidates": candidates,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("response", type=Path,
                        help="saved provider response text; the file is read but not copied")
    parser.add_argument("evidence_input", type=Path,
                        help="saved input with dataset_id, target_origin, findings and evidence")
    parser.add_argument("--scope", type=Path,
                        help="optional scope contract used for the local recipe audit")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        response = args.response.read_text(encoding="utf-8-sig")
        evidence_input = json.loads(args.evidence_input.read_text(encoding="utf-8-sig"))
        scope = ScopeContract.load(args.scope) if args.scope is not None else None
        result = replay_saved_candidate_response(response, evidence_input, scope=scope)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, ensure_ascii=True)
            stream.write("\n")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps({
        "status": result["status"],
        "dataset_id": result["dataset_id"],
        "candidate_count": result["candidate_count"],
        "rejected_candidate_count": result["candidate_parse_summary"]["rejected_candidate_count"],
        "output": str(args.output),
    }))
    return 0 if result["status"] != "failed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
