"""Classify saved AI discovery failures without model calls or raw output."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path

from ai.discovery.result_manager import _case_har
from benchmarking.ai_semantic_discovery_eval import DATASET_DIR


def _failure(item):
    discovery = item["discovery"]
    status, code = discovery["status"], discovery["error_code"]
    message = discovery.get("error_message") or ""
    if status == "completed":
        return "valid_response"
    if status == "invalid_response":
        if code == "INVALID_JSON":
            return "invalid_json"
        if code in {"UNKNOWN_EVIDENCE_REF", "REFERENCE_OUTSIDE_PRESENTED_INPUT"}:
            return "unsupported_evidence_reference"
        if code == "INVALID_ID" and "evidence_refs" in message:
            return "malformed_evidence_reference_id"
        if code and ("MISSING" in code or "REQUIRED" in code):
            return "missing_required_property"
        return "schema_mismatch"
    if status == "model_unavailable":
        if code == "empty_response":
            return "empty_output"
        if code == "transient_http_error" and "HTTP 429" in message:
            return "provider_rate_limit_429"
        if code == "transient_http_error":
            return "provider_http_transient"
        if code == "network_error":
            return "provider_network_or_timeout"
        return "provider_failure"
    return "other_failure"


def diagnose(*paths):
    reports = []
    for path in paths:
        report = json.loads(Path(path).read_text(encoding="utf-8"))
        manifest = json.loads((DATASET_DIR / f"{report['split']}.json").read_text(encoding="utf-8"))
        cases = {case["case_id"]: case for case in manifest["cases"]}
        rows = []
        for item in report["cases"]:
            case = cases[item["case_id"]]
            discovery = item["discovery"]
            rows.append({
                "case_id": item["case_id"], "kind": item["kind"],
                "har_bytes": len(_case_har(case)), "entry_count": len(case["entries"]),
                "operations_included": item["coverage"]["operations_included"],
                "context_truncated": item["coverage"]["context_truncated"],
                "status": discovery["status"], "error_code": discovery["error_code"],
                "failure_category": _failure(item),
                "output_hash_available": discovery["output_sha256"] is not None,
                "output_char_count": discovery.get("output_char_count"),
                "provider_finish_reason": discovery.get("provider_finish_reason"),
                "output_truncation_status": (
                    "reported_length_limit" if str(discovery.get("provider_finish_reason") or "").upper()
                    in {"MAX_TOKENS", "LENGTH", "MAX_OUTPUT_TOKENS"}
                    else "not_recorded" if discovery.get("provider_finish_reason") is None
                    else "not_reported_as_truncated"
                ),
            })
        reports.append({
            "provider": report["provider"], "split": report["split"],
            "label_manifest_sha256": report["label_manifest_sha256"],
            "category_counts": dict(Counter(row["failure_category"] for row in rows)),
            "cases": rows,
        })
    return {"schema_version": 1, "source": "saved_reports_no_provider_calls",
            "reports": reports}


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()
    result = json.dumps(diagnose(*args.reports), indent=2, sort_keys=True) + "\n"
    if args.output:
        if args.output.exists():
            parser.error("output path already exists")
        args.output.write_text(result, encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
