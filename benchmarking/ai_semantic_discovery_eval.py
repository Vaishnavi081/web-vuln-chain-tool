"""Phase 11 synthetic evaluation of independent and combined AI discovery."""

from __future__ import annotations

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

from ai.config import config_from_env
from ai.discovery.result_manager import evaluate_case


DATASET_DIR = Path(__file__).resolve().parents[1] / "data/ai_discovery_v1"


def evaluate(*, split: str, mode: str, provider: str, model=None) -> dict:
    if split not in {"development", "holdout", "holdout_corrected", "ambiguity_dev", "evidence_gate_holdout", "causal_gate_holdout"} or mode not in {"ai_only", "combined"}:
        raise ValueError("invalid split or mode")
    manifest_bytes = (DATASET_DIR / f"{split}.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest.get("split") != split or manifest.get("schema_version") != 1:
        raise ValueError("selected manifest has an invalid split or schema version")
    cases = manifest["cases"]
    if not cases:
        raise ValueError("selected split contains no cases")
    config = config_from_env(provider_override=provider)
    config = replace(config, enabled=True, model=model or config.model, retries=0)
    config.validate()
    results = [evaluate_case(case, config=config, mode=mode) for case in cases]
    labels = sum(len(item["labelled_pairs"]) for item in results)
    baseline_predictions = sum(len(item["deterministic_pairs"]) for item in results)
    baseline_correct = sum(item["baseline_correct"] for item in results)
    ai_predictions = sum(len(item["ai_pairs"]) for item in results)
    ai_correct = sum(item["ai_correct"] for item in results)
    gated_predictions = sum(len(item["gated_pairs"]) for item in results)
    gated_correct = sum(item["gated_correct"] for item in results)
    combined_predictions = sum(len(item["combined_pairs"]) for item in results)
    combined_correct = sum(len(set(map(tuple, item["combined_pairs"]))
                               & set(map(tuple, item["labelled_pairs"]))) for item in results)
    classifications = [row for item in results for row in item["proposal_classifications"]]
    completed = [item for item in results if item["discovery"]["status"] == "completed"]
    negative_cases = [item for item in results if not item["labelled_pairs"]]
    positive_cases = [item for item in results if item["labelled_pairs"]]
    return {
        "schema_version": 1,
        "dataset_id": manifest["dataset_id"],
        "dataset_scope": manifest["scope"],
        "label_manifest_sha256": sha256(manifest_bytes).hexdigest(),
        "split": split,
        "mode": mode,
        "provider": config.provider,
        "model": config.model,
        "prompt_version": config.prompt_version,
        "cases": results,
        "metrics": {
            "case_count": len(results),
            "response_validity_rate": len(completed) / len(results),
            "invalid_response_count": sum(item["discovery"]["status"] == "invalid_response" for item in results),
            "provider_failure_count": sum(item["discovery"]["status"] == "model_unavailable" for item in results),
            "abstention_rate": (sum(not item["ai_pairs"] for item in completed) / len(completed)
                                if completed else None),
            "correct_abstention_count": sum(
                item["discovery"]["status"] == "completed" and not item["ai_pairs"]
                for item in negative_cases
            ),
            "incorrect_abstention_count": sum(
                item["discovery"]["status"] == "completed" and not item["ai_pairs"]
                for item in positive_cases
            ),
            "gated_correct_abstention_count": sum(
                item["discovery"]["status"] == "completed" and not item["gated_pairs"]
                for item in negative_cases
            ),
            "gated_incorrect_abstention_count": sum(
                item["discovery"]["status"] == "completed" and not item["gated_pairs"]
                for item in positive_cases
            ),
            "negative_case_false_positive_rate": (
                sum(bool(item["ai_pairs"]) for item in negative_cases) / len(negative_cases)
                if negative_cases else None
            ),
            "unsupported_reference_rate": (
                sum(any(reason in {"UNKNOWN_EVIDENCE_REF", "EVIDENCE_NOT_BOUND_TO_OPERATION",
                                   "REFERENCE_OUTSIDE_PRESENTED_INPUT", "MISSING_OPERATION_EVIDENCE"}
                        for reason in row["reason_codes"]) for row in classifications) / len(classifications)
                if classifications else None
            ),
            "labelled_relationships": labels,
            "deterministic_precision": baseline_correct / baseline_predictions if baseline_predictions else None,
            "deterministic_recall": baseline_correct / labels if labels else None,
            "ai_precision": ai_correct / ai_predictions if ai_predictions else None,
            "ai_recall": ai_correct / labels if labels else None,
            "gated_precision": gated_correct / gated_predictions if gated_predictions else None,
            "gated_recall": gated_correct / labels if labels else None,
            "true_proposals_retained_by_gate": gated_correct,
            "true_proposals_filtered_by_gate": sum(
                len((set(map(tuple, item["ai_pairs"])) & set(map(tuple, item["labelled_pairs"])))
                    - set(map(tuple, item["gated_pairs"]))) for item in results
            ),
            "labelled_pairs_not_proposed": labels - ai_correct,
            "combined_precision": combined_correct / combined_predictions if combined_predictions else None,
            "combined_recall": combined_correct / labels if labels else None,
            "additional_correct": sum(item["additional_correct"] for item in results),
            "gated_correct": sum(item["gated_correct"] for item in results),
            "gated_false_positives": sum(item["gated_false_positives"] for item in results),
            "gated_unresolved": sum(item["gated_unresolved"] for item in results),
            "additional_correct_with_exact_handoff_support": sum(
                item["additional_correct_with_exact_handoff_support"] for item in results
            ),
            "additional_false_positives": sum(item["additional_false_positives"] for item in results),
            "previously_missed_recovered": sum(item["missed_recovered"] for item in results),
            "unsupported_proposal_rate": (sum(row["category"] == "unsupported" for row in classifications)
                                          / len(classifications) if classifications else None),
            "duplicate_proposal_rate": (sum(row["category"] in {"duplicate", "already_known"}
                                            for row in classifications) / len(classifications)
                                        if classifications else None),
            "ambiguous_proposal_rate": (sum(row["category"] == "ambiguous" for row in classifications)
                                        / len(classifications) if classifications else None),
            "truncation_rate": sum(item["coverage"]["context_truncated"] for item in results) / len(results),
            "model_failure_count": sum(item["discovery"]["status"] != "completed" for item in results),
            "latency_seconds": round(sum(item["latency_seconds"] for item in results), 4),
            "api_cost_usd": None,
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("development", "holdout", "holdout_corrected", "ambiguity_dev", "evidence_gate_holdout", "causal_gate_holdout"), default="development")
    parser.add_argument("--mode", choices=("ai_only", "combined"), required=True)
    parser.add_argument("--provider", choices=("gemini", "groq"), required=True)
    parser.add_argument("--model")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    report = evaluate(split=args.split, mode=args.mode, provider=args.provider, model=args.model)
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        if args.output.exists():
            parser.error("output path already exists")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(serialized, encoding="utf-8")
    print(serialized)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
