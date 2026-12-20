"""Run statistics and optional target-labelled, per-family benchmark scores."""

import json
from collections import Counter
from pathlib import Path

from reasoning.hypothesis import Hypothesis
from benchmarking.quality import audit


def load_labels(path: str, target: str, families: list[str]) -> dict[str, bool]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("target") != target:
        raise ValueError("Benchmark target must match the CLI target URL exactly")
    labels = data.get("labels")
    if not isinstance(labels, dict) or not labels:
        raise ValueError("Expected a nonempty labels object")
    for family, present in labels.items():
        if family not in families or type(present) is not bool:
            raise ValueError("Each label must map a configured chain type to true or false")
    return labels


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 3) if denominator else None


def detection_rates(tp: int, fp: int, fn: int, tn: int) -> dict:
    return {"precision": _rate(tp, tp + fp), "recall": _rate(tp, tp + fn),
            "false_positive_rate": _rate(fp, fp + tn)}


def validation_health(hypotheses: list[Hypothesis]) -> dict:
    """Count recorded events without copying request or response content."""
    responses = rate_limited = server_errors = unavailable = transport_errors = 0
    for hypothesis in hypotheses:
        for event in hypothesis.evidence:
            transport_errors += event.get("error") == "transport"
            code = event.get("status_code")
            if type(code) is int and 100 <= code <= 599:
                responses += 1
                rate_limited += code == 429
                server_errors += code >= 500
                unavailable += code == 503
    return {"recorded_responses": responses, "http_429": rate_limited,
            "http_5xx": server_errors, "http_503": unavailable,
            "transport_errors": transport_errors}


def compute_metrics(hypotheses: list[Hypothesis], labels: dict[str, bool] | None = None,
                    scanner_status: dict | None = None) -> dict:
    counts = Counter(h.status for h in hypotheses)
    predicted = {h.chain_type for h in hypotheses if h.status == "confirmed"}
    if scanner_status is not None and (not isinstance(scanner_status, dict)
                                       or any(not isinstance(s, str) for s in scanner_status.values())):
        raise ValueError("Expected scanner_status to map scanner names to status strings")
    selected = [s for s in (scanner_status or {}).values()
                if s not in {"disabled", "skipped_no_query_params"}]
    completed = sum(s in ("completed", "empty") for s in selected)
    coverage = "unknown"
    if selected:
        coverage = "complete" if completed == len(selected) else "partial" if completed else "unavailable"
    elif scanner_status:
        coverage = ("not_applicable"
                    if all(s in {"disabled", "skipped_no_query_params"}
                           for s in scanner_status.values())
                    else "unavailable")
    metrics = {
        "evidence_quality": audit(hypotheses),
        "total_hypotheses": len(hypotheses),
        "confirmed_hypotheses": counts["confirmed"],
        "unique_confirmed_families": len(predicted),
        "outcomes": dict(counts),
        "confirmation_rate": _rate(counts["confirmed"], len(hypotheses)),
        "benchmark": None,
        "scanner_completion": coverage,
    }
    if coverage in ("partial", "unavailable", "not_applicable"):
        metrics["benchmark_omitted"] = (
            "no_scanners_ran" if coverage == "not_applicable" else "incomplete_scanners"
        )
        return metrics
    if labels is not None:
        proposed = {h.chain_type for h in hypotheses}
        metrics["label_coverage"] = {
            "labelled_families": len(labels),
            "labelled_with_proposal": len(proposed & labels.keys()),
            "labelled_without_proposal": len(labels.keys() - proposed),
            "unlabelled_with_proposal": len(proposed - labels.keys()),
        }
        present = {family for family, value in labels.items() if value}
        absent = labels.keys() - present
        tp, fp = len(predicted & present), len(predicted & absent)
        metrics["benchmark"] = {
            "true_positive": tp, "false_positive": fp,
            "false_negative": len(present) - tp, "true_negative": len(absent) - fp,
            "unlabelled_confirmed_families": len(predicted - labels.keys()),
            **detection_rates(tp, fp, len(present) - tp, len(absent) - fp),
        }
    return metrics


def print_report(metrics: dict, baseline_findings_count: int | None) -> None:
    print("\nRUN SUMMARY")
    print(f"  Scanner completion: {metrics['scanner_completion']}")
    quality = metrics["evidence_quality"]
    print(f"  Evidence: {quality['grades']} | Confirmations needing review: "
          f"{quality['confirmations_needing_review']}")
    if "validation_health" in metrics:
        health = metrics["validation_health"]
        print(f"  Recorded validation responses: {health['recorded_responses']} | "
              f"429: {health['http_429']} | 5xx: {health['http_5xx']} "
              f"(including {health['http_503']} x 503) | transport errors: {health['transport_errors']}")
    print(f"  Hypotheses: {metrics['total_hypotheses']}   Outcomes: {metrics['outcomes']}")
    baseline = "unavailable" if baseline_findings_count is None else baseline_findings_count
    print(f"  Baseline Nuclei findings: {baseline}")
    if metrics.get("benchmark_omitted"):
        print("  Benchmark omitted because selected scanners did not all complete.")
    elif metrics["benchmark"] is None:
        print("  Benchmark scores unavailable without target labels.")
    else:
        for key in ("precision", "recall", "false_positive_rate"):
            value = metrics["benchmark"][key]
            print(f"  {key.replace('_', ' ').title()}: " + ("N/A" if value is None else f"{value:.1%}"))
