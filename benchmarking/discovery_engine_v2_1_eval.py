"""Evaluate v2.1 passive correlation reliability on frozen synthetic HAR cases."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from evidence.passive_dependencies import (
    infer_passive_dependencies_from_har,
    longest_workflow_paths,
)

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "data/discovery_engine_v2_1"
_SPLITS = ("development", "holdout")
_REFERENCE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
_SENSITIVE_KEY = re.compile(
    r"(?:auth|cookie|password|passwd|secret|token|csrf|email|phone|session|credential|api[_-]?key)",
    re.IGNORECASE,
)


def _edge_key(item: dict) -> tuple[str, str, str]:
    return (
        item["producer_finding_id"],
        item["consumer_finding_id"],
        item["correlation_kind"],
    )


def _reference_like(value: object) -> str | None:
    if type(value) is int:
        return str(value) if abs(value) >= 10000 else None
    if not isinstance(value, str) or not _REFERENCE.fullmatch(value):
        return None
    if value.isdigit():
        return value if len(value) >= 5 else None
    if any(char.isalpha() for char in value) and any(char.isdigit() for char in value):
        return value
    return None


def _walk_json(value: object, *, skip_sensitive: bool = False):
    if isinstance(value, dict):
        for key, child in value.items():
            if skip_sensitive and isinstance(key, str) and _SENSITIVE_KEY.search(key):
                continue
            yield from _walk_json(child, skip_sensitive=skip_sensitive)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_json(child, skip_sensitive=skip_sensitive)
    else:
        yield value


def _matched_raw_values(path: Path) -> set[str]:
    """Find reference-shaped values reused in a response and a later request."""
    document = json.loads(path.read_text(encoding="utf-8"))
    entries = document.get("log", {}).get("entries", [])
    responses: list[set[str]] = []
    requests: list[set[str]] = []
    for entry in entries:
        response_values = set()
        content = entry.get("response", {}).get("content", {})
        if isinstance(content, dict) and isinstance(content.get("text"), str):
            try:
                body = json.loads(content["text"])
            except json.JSONDecodeError:
                body = None
            if body is not None:
                response_values.update(
                    token for value in _walk_json(body, skip_sensitive=True)
                    if (token := _reference_like(value)) is not None
                )
        request_values = set()
        request = entry.get("request", {})
        url = request.get("url")
        if isinstance(url, str):
            for segment in urlsplit(url).path.split("/"):
                token = _reference_like(unquote(segment))
                if token is not None:
                    request_values.add(token)
        post_data = request.get("postData", {})
        if isinstance(post_data, dict) and isinstance(post_data.get("text"), str):
            try:
                body = json.loads(post_data["text"])
            except json.JSONDecodeError:
                body = None
            if body is not None:
                request_values.update(
                    token for value in _walk_json(body, skip_sensitive=True)
                    if (token := _reference_like(value)) is not None
                )
        responses.append(response_values)
        requests.append(request_values)
    matched = set()
    for producer_index, response_values in enumerate(responses):
        for consumer_index, request_values in enumerate(requests):
            if producer_index != consumer_index:
                matched.update(response_values & request_values)
    return matched


def _case_result(path: Path, label: dict) -> dict:
    result = infer_passive_dependencies_from_har(path, "https://app.example.test")
    predicted = [
        {
            "dependency_id": edge.dependency_id,
            "value_correlation_id": edge.value_correlation_id,
            "producer_finding_id": edge.producer_finding_id,
            "consumer_finding_id": edge.consumer_finding_id,
            "correlation_kind": edge.correlation_kind,
            "interpretation": edge.interpretation,
            "resource_identity_status": edge.resource_identity_status,
            "temporal_basis": edge.temporal_basis,
            "capture_order_relation": edge.capture_order_relation,
            "timing_source": edge.timing_source,
            "producer_location": edge.producer_location,
            "consumer_location": edge.consumer_location,
        }
        for edge in result.dependency_candidates
    ]
    expected = label["expected_dependency_candidates"]
    expected_counts = Counter(_edge_key(item) for item in expected)
    predicted_counts = Counter(_edge_key(item) for item in predicted)
    correct = sum((expected_counts & predicted_counts).values())
    paths = longest_workflow_paths(result)
    maximum_nodes = max((item["node_count"] for item in paths), default=0)
    raw_values = _matched_raw_values(path)
    serialized = json.dumps({
        "correlations": result.correlations,
        "dependency_candidates": result.dependency_candidates,
        "paths": paths,
    }, default=lambda item: item.__dict__, sort_keys=True)
    observation_ids = {item.observation_id for item in result.inventory.observations}
    cited_occurrences = [part for correlation in result.correlations
                         for part in correlation.participants]
    return {
        "case_id": path.stem,
        "expected_correlation_status": label["expected_correlation_status"],
        "actual_correlation_statuses": [item.status for item in result.correlations],
        "correlation_status_matches_ground_truth": (
            [item.status for item in result.correlations]
            == ([label["expected_correlation_status"]]
                if label["expected_correlation_status"] is not None else [])
        ),
        "expected_dependency_candidate_count": len(expected),
        "predicted_dependency_candidate_count": len(predicted),
        "correct_dependency_candidate_count": correct,
        "false_positive_dependency_candidate_count": sum(
            (predicted_counts - expected_counts).values()
        ),
        "missed_dependency_candidate_count": sum(
            (expected_counts - predicted_counts).values()
        ),
        "dependency_candidates": predicted,
        "expected_max_workflow_nodes": label["expected_max_workflow_nodes"],
        "actual_max_workflow_nodes": maximum_nodes,
        "workflow_length_matches_ground_truth": (
            maximum_nodes == label["expected_max_workflow_nodes"]
        ),
        "correlation_status_counts": result.diagnostics["correlation_status_counts"],
        "participant_occurrence_count": len(cited_occurrences),
        "all_participants_cite_imported_observations": all(
            item.observation_id in observation_ids for item in cited_occurrences
        ),
        "resource_identity_claims": len(result.resource_claims),
        "resource_identity_left_unestablished": all(
            edge.resource_identity_status == "not_established"
            for edge in result.dependency_candidates
        ),
        "matched_raw_values_absent_from_output": all(
            value not in serialized for value in raw_values
        ),
        "matched_reference_values_retained": result.diagnostics[
            "matched_reference_values_retained"
        ],
        "repeat_run_deterministic": (
            result == infer_passive_dependencies_from_har(
                path, "https://app.example.test"
            )
        ),
    }


def evaluate() -> dict:
    truth = json.loads((DEFAULT_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    if truth.get("schema_version") != 1 or not isinstance(truth.get("cases"), dict):
        raise ValueError("v2.1 ground truth must use schema_version 1 and a cases map")
    results = {}
    evaluated_case_ids = set()
    for split in _SPLITS:
        files = sorted((DEFAULT_DIR / split).glob("*.har"))
        case_ids = {path.stem for path in files}
        expected_ids = {
            case_id for case_id, case_split in truth["case_splits"].items()
            if case_split == split
        }
        if case_ids != expected_ids:
            raise ValueError(f"{split} HAR cases do not match frozen split labels")
        evaluated_case_ids.update(case_ids)
        case_results = [_case_result(path, truth["cases"][path.stem]) for path in files]
        expected_count = sum(item["expected_dependency_candidate_count"]
                             for item in case_results)
        predicted_count = sum(item["predicted_dependency_candidate_count"]
                              for item in case_results)
        correct_count = sum(item["correct_dependency_candidate_count"]
                            for item in case_results)
        false_count = sum(item["false_positive_dependency_candidate_count"]
                          for item in case_results)
        missed_count = sum(item["missed_dependency_candidate_count"]
                           for item in case_results)
        labels_for_split = {
            case_id: truth["cases"][case_id] for case_id in sorted(case_ids)
        }
        results[split] = {
            "case_count": len(case_results),
            "expected_dependency_candidate_count": expected_count,
            "predicted_dependency_candidate_count": predicted_count,
            "correct_dependency_candidate_count": correct_count,
            "false_positive_dependency_candidate_count": false_count,
            "missed_dependency_candidate_count": missed_count,
            "precision": correct_count / predicted_count if predicted_count else None,
            "recall": correct_count / expected_count if expected_count else None,
            "negative_cases_with_proposals": sum(
                item["expected_dependency_candidate_count"] == 0
                and item["predicted_dependency_candidate_count"] > 0
                for item in case_results
            ),
            "correlation_status_match_count": sum(
                item["correlation_status_matches_ground_truth"] for item in case_results
            ),
            "matched_raw_values_absent_from_output": all(
                item["matched_raw_values_absent_from_output"] for item in case_results
            ),
            "all_resource_identity_claims_absent": all(
                item["resource_identity_claims"] == 0
                and item["resource_identity_left_unestablished"]
                for item in case_results
            ),
            "ground_truth_sha256": hashlib.sha256(
                json.dumps(labels_for_split, sort_keys=True,
                           separators=(",", ":")).encode()
            ).hexdigest(),
            "cases": case_results,
        }
    if evaluated_case_ids != set(truth["cases"]):
        raise ValueError("development and holdout HAR IDs must exactly match frozen ground truth")
    return {
        "schema_version": 1,
        "report_id": "discovery-engine-v2.1-correlation-reliability",
        "ground_truth_dataset_id": truth["dataset_id"],
        "holdout_protocol": "cases_and_labels_frozen_before_v2_1_implementation",
        "interpretation": (
            "Synthetic correlation-reliability results only. Exact value reuse can support "
            "a generic operation dependency candidate when unique and temporally supported. "
            "No result establishes resource identity, exploitability, or authorization impact."
        ),
        "timing_trust_boundary": (
            "StartedDateTime and time are trusted as recorded by the HAR capture tool. "
            "Their clock accuracy and cross-capture comparability are not independently verified."
        ),
        "matched_reference_values_retained": False,
        "splits": results,
    }


def main() -> int:
    report = evaluate()
    output = DEFAULT_DIR / "report.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
