"""Score a saved detailed report against target-specific labels, offline."""

import argparse
import hashlib
import json
from pathlib import Path

from benchmarking.metrics import compute_metrics, detection_rates, load_labels
from benchmarking.quality import calibration, grade
from config.settings import CHAIN_TYPES
from reasoning.hypothesis import Hypothesis


def compute_conditional_edge_metrics(ground_truth_nodes, ground_truth_edges,
                                     discovered_nodes, predicted_edges) -> dict:
    """Measure edge-reasoning quality separately from node discovery recall.

    Given goal-reaching ground-truth nodes ``V_g`` and edges ``E_g``, restrict
    eligible edges to ``E_cond = {(u, v) in E_g | u in V_TP and v in V_TP}``
    where ``V_TP = V_g & discovered_nodes``. Precision is evaluated over
    predicted edges whose endpoints are both in ``V_g`` (matching the node-
    isolated evaluation methodology).
    """
    v_g = {str(n) for n in (ground_truth_nodes or ()) if n}
    v_tp = v_g & {str(n) for n in (discovered_nodes or ()) if n}
    e_g = {(str(u), str(v)) for u, v in (ground_truth_edges or ()) if u and v}
    e_pred = {(str(u), str(v)) for u, v in (predicted_edges or ()) if u and v}
    e_cond = {(u, v) for u, v in e_g if u in v_tp and v in v_tp}
    tp_edges = e_pred & e_cond
    eligible_pred = {(u, v) for u, v in e_pred if u in v_g and v in v_g}
    fp_edges = eligible_pred - e_g
    node_recall = round(len(v_tp) / len(v_g), 4) if v_g else None
    cond_recall = round(len(tp_edges) / len(e_cond), 4) if e_cond else None
    edge_precision = (
        round(len(tp_edges) / (len(tp_edges) + len(fp_edges)), 4)
        if (tp_edges or fp_edges) else None
    )
    return {
        "goal_nodes_total": len(v_g),
        "goal_nodes_discovered": len(v_tp),
        "goal_node_recall": node_recall,
        "conditional_edges_eligible": len(e_cond),
        "conditional_edges_recovered": len(tp_edges),
        "conditional_edge_recall": cond_recall,
        "edge_false_positives": len(fp_edges),
        "edge_precision": edge_precision,
    }


def evaluate(report_path: Path, labels_path: str, review_path: Path | None = None) -> dict:
    raw = report_path.read_bytes()
    report = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(report, dict) or not isinstance(report.get("target"), str):
        raise ValueError("A detailed report with a target URL is required")
    labels = load_labels(labels_path, report["target"], CHAIN_TYPES)
    records = report.get("hypotheses_proposed")
    if not isinstance(records, list):
        raise ValueError("Report is missing its hypothesis list")
    hypotheses = []
    for record in records:
        if not isinstance(record, dict) or record.get("chain_type") not in CHAIN_TYPES:
            raise ValueError("Report contains an unknown hypothesis family")
        status = record.get("status")
        if status not in ("confirmed", "failed", "inconclusive", "observed", "suspected", "pending"):
            raise ValueError("Report contains a missing or unknown hypothesis status")
        hypotheses.append(Hypothesis(record["chain_type"], [], "", status=status,
                                     evidence=record.get("evidence", [])))
    metrics = compute_metrics(hypotheses, labels, report.get("scanner_status"))
    supported = [h for h in hypotheses if h.status == "confirmed" and grade(h.evidence) == "E2"]
    metrics["evidence_filtered_benchmark"] = compute_metrics(
        supported, labels, report.get("scanner_status"))["benchmark"]
    mode = report.get("reasoning_mode")
    rag = report.get("rag_enabled")
    metrics["configuration"] = {
        "reasoning_mode": mode if mode in ("hybrid", "llm", "fallback") else "unknown",
        "rag_enabled": rag if type(rag) is bool else None,
    }
    scores = calibration(records, labels)
    metrics["calibration"] = scores if metrics["benchmark"] is not None else None
    if review_path:
        review = json.loads(review_path.read_text(encoding="utf-8-sig"))
        if not isinstance(review, dict) or review.get("sha256") != hashlib.sha256(raw).hexdigest():
            raise ValueError("Review does not match the report digest")
        grades = review.get("grades")
        if not isinstance(grades, dict) or not grades:
            raise ValueError("Expected reviewed row grades")
        counts = {"E3": 0, "E4": 0}
        rows = {str(i): h for i, h in enumerate(hypotheses, 1)}
        for row, level in grades.items():
            if row not in rows or level not in ("E3", "E4"):
                raise ValueError("Invalid reviewed row or grade")
            if rows[row].status != "confirmed" or grade(rows[row].evidence) != "E2":
                raise ValueError("Review requires a confirmed E2 row")
            counts[level] += 1
        metrics["reviewer_attestations"] = counts
    return metrics


def compare(first: Path, second: Path, labels: str) -> dict:
    left, right = evaluate(first, labels), evaluate(second, labels)
    # Both targets must match the same label file. Require known completion for deltas.
    delta = None
    if all(m["scanner_completion"] == "complete" for m in (left, right)):
        delta = {}
        for key in ("precision", "recall", "false_positive_rate"):
            a, b = left["benchmark"][key], right["benchmark"][key]
            delta[key] = None if a is None or b is None else round(b - a, 3)
    return {"first": left, "second": right, "second_minus_first": delta}


def evaluate_suite(manifest: Path) -> dict:
    """Pool independently labelled case/family decisions across saved reports."""
    data = json.loads(manifest.read_text(encoding="utf-8-sig"))
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list) or not cases:
        raise ValueError("Suite requires a nonempty cases list")
    results = {}
    seen_reports = set()
    totals = dict.fromkeys(("true_positive", "false_positive", "false_negative", "true_negative",
                            "unlabelled_confirmed_families"), 0)
    for i, case in enumerate(cases, 1):
        if not isinstance(case, dict) or not all(isinstance(case.get(key), str) and case[key].strip()
                                                 for key in ("id", "report", "labels")):
            raise ValueError(f"Case {i} requires id, report and labels strings")
        report = (manifest.parent / case["report"]).resolve()
        if case["id"] in results or report in seen_reports:
            raise ValueError(f"Repeated case ID or report in case {i}")
        seen_reports.add(report)
        try:
            result = evaluate(report, str(manifest.parent / case["labels"]))
        except (ValueError, OSError) as exc:
            raise ValueError(f"Case {i}: {exc}") from exc
        results[case["id"]] = result
        if result["benchmark"] is None:
            continue
        for key in totals:
            totals[key] += result["benchmark"][key]
    rates = detection_rates(totals["true_positive"], totals["false_positive"],
                            totals["false_negative"], totals["true_negative"])
    excluded = [key for key, result in results.items() if result["benchmark"] is None]
    scored = len(results) - len(excluded)
    return {"case_count": len(results), "scored_count": scored, "excluded_cases": excluded,
            "pooled": {**totals, **rates} if scored else None, "cases": results}


def main(argv=None, *, prog=None) -> None:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, allow_abbrev=False)
    parser.add_argument("report", type=Path, nargs="?")
    parser.add_argument("labels", nargs="?")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--compare", type=Path, help="Second report for the same target and labels")
    group.add_argument("--review", type=Path, help="Reviewer grades bound to this report")
    parser.add_argument("--suite", metavar="FILE", type=Path, help="Score a manifest of saved reports")
    args = parser.parse_args(argv)
    try:
        if args.suite and (args.report or args.labels or args.compare or args.review):
            parser.error("Use either --suite or a report and labels pair")
        if args.suite:
            metrics = evaluate_suite(args.suite)
        elif args.report and args.labels:
            metrics = (compare(args.report, args.compare, args.labels) if args.compare
                       else evaluate(args.report, args.labels, args.review))
        else:
            parser.error("Supply a report and labels pair or --suite FILE")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
