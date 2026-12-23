"""Evaluate passive workflow behavior on the frozen synthetic v2.2 suite."""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from evidence.passive_dependencies import (
    infer_passive_dependencies_from_har,
    longest_workflow_paths,
    reference_value_eligibility,
)

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "data/discovery_engine_v2_2"
_SPLITS = ("development", "holdout")
_SENSITIVE_KEY = re.compile(
    r"(?:auth|cookie|password|passwd|secret|token|csrf|email|phone|session|credential|api[_-]?key)",
    re.IGNORECASE,
)
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,160}")


def _edge_key(item: dict) -> tuple[str, str, str]:
    return (
        item["producer_finding_id"],
        item["consumer_finding_id"],
        item["correlation_kind"],
    )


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


def _is_json_text(text: object, mime_type: object) -> bool:
    return (isinstance(text, str)
            and (isinstance(mime_type, str) and "json" in mime_type.casefold()
                 or text.lstrip().startswith(("{", "["))))


def _json_body_values(text: object, mime_type: object) -> set[str]:
    if not _is_json_text(text, mime_type):
        return set()
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return set()
    result = set()
    for scalar in _walk_json(value, skip_sensitive=True):
        if (isinstance(scalar, (str, int)) and not isinstance(scalar, bool)
                and reference_value_eligibility(scalar) == "supported"):
            result.add(str(scalar))
    return result


def _raw_correlated_values(path: Path) -> set[str]:
    """Collect matched values from locations inspected by the extractor."""
    document = json.loads(path.read_text(encoding="utf-8"))
    response_values = []
    request_values = []
    for entry in document.get("log", {}).get("entries", []):
        response = entry.get("response", {})
        content = response.get("content", {})
        response_values.append(_json_body_values(
            content.get("text"), content.get("mimeType")
        ))
        request = entry.get("request", {})
        request_set = set()
        url = request.get("url")
        if isinstance(url, str):
            for segment in urlsplit(url).path.split("/"):
                token = unquote(segment)
                if reference_value_eligibility(token) == "supported":
                    request_set.add(token)
        post_data = request.get("postData", {})
        if isinstance(post_data, dict):
            request_set.update(_json_body_values(
                post_data.get("text"), post_data.get("mimeType")
            ))
        request_values.append(request_set)
    matched = set()
    for produced in response_values:
        for consumed in request_values:
            matched.update(produced & consumed)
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
            "timing_source": edge.timing_source,
            "capture_order_relation": edge.capture_order_relation,
        }
        for edge in result.dependency_candidates
    ]
    expected = label["expected_dependency_candidates"]
    expected_counts = Counter(_edge_key(item) for item in expected)
    predicted_counts = Counter(_edge_key(item) for item in predicted)
    correct = sum((expected_counts & predicted_counts).values())
    paths = longest_workflow_paths(result)
    maximum_nodes = max((item["node_count"] for item in paths), default=0)
    statuses = sorted(item.status for item in result.correlations)
    expected_statuses = sorted(label["expected_correlation_statuses"])
    serialized = json.dumps({
        "correlations": result.correlations,
        "dependency_candidates": result.dependency_candidates,
        "paths": paths,
    }, default=lambda item: item.__dict__, sort_keys=True)
    raw_values = _raw_correlated_values(path)
    observation_ids = {item.observation_id for item in result.inventory.observations}
    participants = [participant for correlation in result.correlations
                    for participant in correlation.participants]
    return {
        "case_id": path.stem,
        "dimensions": label["dimensions"],
        "expected_correlation_statuses": expected_statuses,
        "actual_correlation_statuses": statuses,
        "correlation_statuses_match": expected_statuses == statuses,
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
        "participant_count": len(participants),
        "participant_provenance_complete": all(
            participant.observation_id in observation_ids for participant in participants
        ),
        "resource_identity_claim_count": len(result.resource_claims),
        "matched_values_absent_from_output": all(value not in serialized for value in raw_values),
        "repeat_run_deterministic": (
            result == infer_passive_dependencies_from_har(path, "https://app.example.test")
        ),
    }


def _format_coverage(truth: dict, case_results_by_id: dict[str, dict]) -> dict:
    probe_document = json.loads(
        (DEFAULT_DIR / "identifier_format_probes.json").read_text(encoding="utf-8")
    )
    probes = probe_document["probes"]
    probe_results = []
    for item in probes:
        actual = reference_value_eligibility(item["value"])
        probe_results.append({
            "format": item["format"],
            "expected_syntax": item["expected_syntax"],
            "actual_syntax": actual,
            "matches_expected": actual == item["expected_syntax"],
        })

    format_cases: dict[str, dict] = defaultdict(lambda: {
        "case_count": 0,
        "input_locations": set(),
        "expected_syntax_classes": set(),
        "observed_status_counts": Counter(),
    })
    case_by_id = truth["cases"]
    location_cases: dict[str, dict] = defaultdict(lambda: {
        "case_count": 0,
        "actual_correlation_status_counts": Counter(),
    })
    for case_id, label in case_by_id.items():
        statuses = Counter(case_results_by_id[case_id]["actual_correlation_statuses"])
        if not statuses:
            statuses["no_correlation"] = 1
        for format_record in label["identifier_formats"]:
            row = format_cases[format_record["format"]]
            row["case_count"] += 1
            row["input_locations"].add(format_record["input_location"])
            row["expected_syntax_classes"].add(format_record["expected_syntax"])
            row["observed_status_counts"].update(statuses)
            location_row = location_cases[format_record["input_location"]]
            location_row["case_count"] += 1
            location_row["actual_correlation_status_counts"].update(statuses)
    by_format = {
        name: {
            "case_count": row["case_count"],
            "input_locations": sorted(row["input_locations"]),
            "expected_syntax_classes": sorted(row["expected_syntax_classes"]),
            "actual_correlation_status_counts": dict(sorted(row["observed_status_counts"].items())),
        }
        for name, row in sorted(format_cases.items())
    }
    by_location = {
        name: {
            "case_count": row["case_count"],
            "actual_correlation_status_counts": dict(
                sorted(row["actual_correlation_status_counts"].items())
            ),
        }
        for name, row in sorted(location_cases.items())
    }
    probe_mismatches = [
        {"format": item["format"], "expected_syntax": item["expected_syntax"],
         "actual_syntax": item["actual_syntax"]}
        for item in probe_results if not item["matches_expected"]
    ]
    return {
        "probe_set_id": probe_document["probe_set_id"],
        "probe_count": len(probe_results),
        "probe_match_count": sum(item["matches_expected"] for item in probe_results),
        "supported_probe_formats": sorted(
            item["format"] for item in probe_results if item["actual_syntax"] == "supported"
        ),
        "excluded_probe_formats": sorted(
            item["format"] for item in probe_results if item["actual_syntax"] == "excluded"
        ),
        "probe_mismatches": probe_mismatches,
        "probe_results": probe_results,
        "trace_format_outcomes": by_format,
        "input_location_outcomes": by_location,
        "ambiguous_trace_formats": sorted(
            name for name, row in by_format.items()
            if any(key.startswith("ambiguous_")
                   for key in row["actual_correlation_status_counts"])
        ),
        "no_correlation_trace_formats": sorted(
            name for name, row in by_format.items()
            if "no_correlation" in row["actual_correlation_status_counts"]
        ),
    }


def evaluate() -> dict:
    truth = json.loads((DEFAULT_DIR / "ground_truth.json").read_text(encoding="utf-8"))
    if (truth.get("schema_version") != 1 or truth.get("suite_type") != "synthetic_only"
            or not isinstance(truth.get("cases"), dict)):
        raise ValueError("v2.2 labels must describe the frozen synthetic suite")
    results = {}
    evaluated = set()
    all_case_results = {}
    for split in _SPLITS:
        case_files = sorted((DEFAULT_DIR / split).glob("*.har"))
        actual_ids = {path.stem for path in case_files}
        expected_ids = {case_id for case_id, label in truth["cases"].items()
                        if label["split"] == split}
        if actual_ids != expected_ids:
            raise ValueError(f"{split} HAR cases do not match frozen labels")
        evaluated.update(actual_ids)
        case_results = [_case_result(path, truth["cases"][path.stem])
                        for path in case_files]
        all_case_results.update({item["case_id"]: item for item in case_results})
        expected = sum(item["expected_dependency_candidate_count"] for item in case_results)
        predicted = sum(item["predicted_dependency_candidate_count"] for item in case_results)
        correct = sum(item["correct_dependency_candidate_count"] for item in case_results)
        false_positive = sum(item["false_positive_dependency_candidate_count"]
                             for item in case_results)
        missed = sum(item["missed_dependency_candidate_count"] for item in case_results)
        labels = {case_id: truth["cases"][case_id] for case_id in sorted(actual_ids)}
        results[split] = {
            "case_count": len(case_results),
            "expected_dependency_candidate_count": expected,
            "predicted_dependency_candidate_count": predicted,
            "correct_dependency_candidate_count": correct,
            "false_positive_dependency_candidate_count": false_positive,
            "missed_dependency_candidate_count": missed,
            "precision": correct / predicted if predicted else None,
            "recall": correct / expected if expected else None,
            "correlation_status_match_count": sum(
                item["correlation_statuses_match"] for item in case_results
            ),
            "workflow_length_match_count": sum(
                item["workflow_length_matches_ground_truth"] for item in case_results
            ),
            "matched_values_absent_from_output": all(
                item["matched_values_absent_from_output"] for item in case_results
            ),
            "all_resource_identity_claims_absent": all(
                item["resource_identity_claim_count"] == 0 for item in case_results
            ),
            "ground_truth_sha256": hashlib.sha256(
                json.dumps(labels, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            "cases": case_results,
        }
    if evaluated != set(truth["cases"]):
        raise ValueError("all frozen v2.2 cases must be assigned to a split")
    report = {
        "schema_version": 1,
        "report_id": "discovery-engine-v2.2-synthetic-passive-workflow-evaluation",
        "dataset_id": truth["dataset_id"],
        "dataset_scope": "synthetic_only",
        "independently_collected_authorized_traces": 0,
        "holdout_protocol": "cases_and_labels_frozen_before_v2_2_evaluator",
        "timing_trust_boundary": (
            "HAR startedDateTime and time are assumed to be trustworthy capture-tool values. "
            "Clock quality and cross-capture comparability are not independently verified."
        ),
        "interpretation": (
            "This synthetic suite measures selected workflow and extraction behaviors. "
            "It does not estimate performance on deployed applications or establish security impact."
        ),
        "identifier_format_coverage": _format_coverage(truth, all_case_results),
        "splits": results,
    }
    serialized = json.dumps(report, sort_keys=True)
    probes = json.loads(
        (DEFAULT_DIR / "identifier_format_probes.json").read_text(encoding="utf-8")
    )["probes"]
    if any(re.search(
        rf"(?<![A-Za-z0-9_-]){re.escape(str(item['value']))}(?![A-Za-z0-9_-])",
        serialized,
    ) for item in probes):
        raise ValueError("raw identifier-format probe values must not appear in the report")
    return report


def main() -> int:
    report = evaluate()
    output = DEFAULT_DIR / "report.json"
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
