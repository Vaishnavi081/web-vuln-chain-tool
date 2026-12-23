"""Offline scoring helpers for version 3 directional relationship labels."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH_PATH = ROOT / "data/privilege_semantics_v3/directional_ground_truth.json"
LABELS = {"supported", "contradicted", "unknown"}


def load_ground_truth(path: Path = GROUND_TRUTH_PATH) -> dict[str, dict[str, object]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("schema_version") != 3 or set(payload.get("label_space", [])) != LABELS:
        raise ValueError("invalid directional ground-truth version or label space")
    cases = {}
    for case in payload.get("cases", []):
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or case_id in cases:
            raise ValueError("directional ground truth contains an invalid or duplicate case ID")
        directions = {}
        for row in case.get("directions", []):
            source, target, label = row.get("from_route"), row.get("to_route"), row.get("label")
            if (not isinstance(source, str) or not isinstance(target, str) or source == target
                    or label not in LABELS):
                raise ValueError(f"invalid directional label in case {case_id}")
            key = (source, target)
            if key in directions:
                raise ValueError(f"duplicate direction in case {case_id}")
            refs = row.get("evidence_refs", [])
            if label in {"supported", "contradicted"} and not refs:
                raise ValueError(f"non-unknown direction needs evidence in case {case_id}")
            if label == "unknown" and refs:
                raise ValueError(f"unknown direction cannot cite decisive evidence in case {case_id}")
            directions[key] = row
        for source, target in directions:
            if (target, source) not in directions:
                raise ValueError(f"directional pair lacks reverse adjudication in case {case_id}")
        cases[case_id] = {**case, "_directions": directions}
    return cases


def score_directional_predictions(case_id: str, predictions: list[Mapping[str, object]],
                                  ground_truth: Mapping[str, Mapping[str, object]] | None = None
                                  ) -> dict[str, object]:
    truth_cases = ground_truth if ground_truth is not None else load_ground_truth()
    if case_id not in truth_cases:
        raise ValueError(f"unknown directional case {case_id}")
    directions = truth_cases[case_id]["_directions"]
    predicted = {}
    unadjudicated = []
    for item in predictions:
        source, target, label = item.get("from_route"), item.get("to_route"), item.get("label")
        if not isinstance(source, str) or not isinstance(target, str) or label not in LABELS:
            raise ValueError("prediction needs from_route, to_route, and a v3 label")
        key = (source, target)
        if key in predicted:
            raise ValueError("duplicate predicted direction")
        if key not in directions:
            unadjudicated.append({"from_route": source, "to_route": target, "label": label})
            continue
        predicted[key] = str(label)

    correct = correct_supported = correct_contradicted = 0
    correct_abstentions = incorrect_abstentions = false_supported = false_contradicted = 0
    missed_supported = missed_contradicted = 0
    rows = []
    for key, expected_row in directions.items():
        expected = str(expected_row["label"])
        actual = predicted.get(key)
        if actual is None:
            rows.append({"from_route": key[0], "to_route": key[1],
                         "expected": expected, "predicted": None, "status": "omitted"})
            if expected == "supported":
                missed_supported += 1
            elif expected == "contradicted":
                missed_contradicted += 1
            continue
        exact = actual == expected
        correct += int(exact)
        correct_supported += int(exact and expected == "supported")
        correct_contradicted += int(exact and expected == "contradicted")
        correct_abstentions += int(exact and expected == "unknown")
        incorrect_abstentions += int(actual == "unknown" and expected != "unknown")
        false_supported += int(actual == "supported" and expected != "supported")
        false_contradicted += int(actual == "contradicted" and expected != "contradicted")
        missed_supported += int(expected == "supported" and actual != "supported")
        missed_contradicted += int(expected == "contradicted" and actual != "contradicted")
        rows.append({"from_route": key[0], "to_route": key[1],
                     "expected": expected, "predicted": actual,
                     "status": "correct" if exact else "mismatch"})

    supported_total = sum(row["label"] == "supported" for row in directions.values())
    supported_predictions = sum(label == "supported" for label in predicted.values())
    return {
        "case_id": case_id,
        "adjudicated_direction_count": len(directions),
        "scored_prediction_count": len(predicted),
        "supported_prediction_count": sum(label == "supported" for label in predicted.values()),
        "omitted_direction_count": len(directions) - len(predicted),
        "unadjudicated_prediction_count": len(unadjudicated),
        "unadjudicated_predictions": unadjudicated,
        "exact_label_matches": correct,
        "accuracy": correct / len(directions) if directions else None,
        "supported_precision": correct_supported / supported_predictions if supported_predictions else None,
        "supported_recall": correct_supported / supported_total if supported_total else None,
        "correct_supported": correct_supported,
        "correct_contradicted": correct_contradicted,
        "correct_abstentions": correct_abstentions,
        "incorrect_abstentions": incorrect_abstentions,
        "false_supported_claims": false_supported,
        "false_contradiction_claims": false_contradicted,
        "missed_supported_directions": missed_supported,
        "missed_contradicted_directions": missed_contradicted,
        "directions": rows,
    }


def score_directional_batch(
    predictions_by_case: Mapping[str, list[Mapping[str, object]]],
    ground_truth: Mapping[str, Mapping[str, object]] | None = None,
) -> dict[str, object]:
    """Score a complete corpus and expose both direction- and case-level results.

    Missing case predictions are scored as empty lists. Predictions for IDs
    outside the frozen ground truth are rejected so they cannot silently
    disappear from the case-level denominator.
    """
    truth_cases = ground_truth if ground_truth is not None else load_ground_truth()
    unknown_case_ids = sorted(set(predictions_by_case) - set(truth_cases))
    if unknown_case_ids:
        raise ValueError(f"predictions contain unknown case IDs: {unknown_case_ids}")

    case_scores = {
        case_id: score_directional_predictions(
            case_id, predictions_by_case.get(case_id, []), truth_cases
        )
        for case_id in truth_cases
    }
    direction_fields = (
        "adjudicated_direction_count",
        "scored_prediction_count",
        "supported_prediction_count",
        "omitted_direction_count",
        "unadjudicated_prediction_count",
        "exact_label_matches",
        "correct_supported",
        "correct_contradicted",
        "correct_abstentions",
        "incorrect_abstentions",
        "false_supported_claims",
        "false_contradiction_claims",
        "missed_supported_directions",
        "missed_contradicted_directions",
    )
    totals = {
        field: sum(int(score[field]) for score in case_scores.values())
        for field in direction_fields
    }
    supported_total = sum(
        row["label"] == "supported"
        for case in truth_cases.values()
        for row in case["_directions"].values()
    )
    supported_predictions = totals["supported_prediction_count"]
    direction_count = totals["adjudicated_direction_count"]
    case_count = len(case_scores)
    fully_correct_cases = [
        case_id for case_id, score in case_scores.items()
        if score["exact_label_matches"] == score["adjudicated_direction_count"]
        and score["omitted_direction_count"] == 0
        and score["unadjudicated_prediction_count"] == 0
    ]
    case_accuracies = [float(score["accuracy"]) for score in case_scores.values()
                       if score["accuracy"] is not None]

    return {
        "case_count": case_count,
        "direction_level": {
            **totals,
            "accuracy": totals["exact_label_matches"] / direction_count
            if direction_count else None,
            "supported_precision": totals["correct_supported"] / supported_predictions
            if supported_predictions else None,
            "supported_recall": totals["correct_supported"] / supported_total
            if supported_total else None,
            "adjudicated_supported_direction_count": supported_total,
            "supported_prediction_count": supported_predictions,
        },
        "case_level": {
            "fully_correct_case_count": len(fully_correct_cases),
            "fully_correct_case_ids": fully_correct_cases,
            "full_case_match_rate": len(fully_correct_cases) / case_count if case_count else None,
            "mean_case_accuracy": sum(case_accuracies) / len(case_accuracies)
            if case_accuracies else None,
            "cases_are_not_assumed_independent": True,
        },
        "cases": case_scores,
    }
