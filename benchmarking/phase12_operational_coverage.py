"""Read-only Phase 12 coverage and accounting assessment of recorded runs."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import urlsplit


FAMILIES = frozenset({"mass_assignment_to_admin", "multi_session_idor_read"})
ABS_CODES = frozenset({
    "ABS_NO_ROUTE", "ABS_NO_PROFILE", "ABS_INCOMPLETE_CONTRACT",
    "ABS_CONFLICTING_IMPORT", "ABS_SCOPE", "ABS_BUDGET",
    "ABS_SCANNER_ACCOUNTING", "ABS_AMBIGUOUS_EVIDENCE",
    "ABS_FAMILY_NOT_ALLOWLISTED",
})
VAL_CODES = frozenset({
    "VAL_VERIFIED", "VAL_NEGATIVE_CONTROL", "VAL_ASSERTION_WEAK",
    "VAL_PRINCIPAL_UNCLEAR", "VAL_NETWORK_INCONCLUSIVE", "VAL_ERROR",
})
STAGES = frozenset({
    "route_discovery", "normalization", "profile_binding",
    "candidate_construction", "validation", "reporting",
})
LEDGER_OUTCOMES = frozenset({
    "ok", "scope_denied", "budget_stop", "rate_limited", "error", "cancelled",
})


def _operation(item: dict) -> tuple[str, str]:
    method = item.get("method")
    route = item.get("route")
    if (not isinstance(method, str) or not isinstance(route, str)
            or not method.isalpha() or not route.startswith("/")
            or urlsplit(route).query or urlsplit(route).fragment):
        raise ValueError("operations require a method and query-free route path")
    return method.upper(), route


def _ledger_status(record: dict, counts: dict | None, total: int | None) -> str:
    events = record.get("ledger_events")
    if events is None:
        return "unknown_no_event_ledger"
    if not isinstance(events, list):
        raise ValueError("ledger_events must be a list")
    started = Counter()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("ledger event must be an object")
        required = {"run_id", "target_fingerprint", "actor", "method", "url_or_route",
                    "outcome", "bytes_in", "bytes_out", "ts", "counts_toward_budget"}
        if not required <= set(event):
            raise ValueError("ledger event lacks required fields")
        if event["run_id"] != record.get("run_id") or not event["target_fingerprint"]:
            raise ValueError("ledger event has wrong run or target")
        actor = event["actor"]
        if not isinstance(actor, str) or not (actor == "python" or actor.startswith("scanner:")):
            raise ValueError("ledger actor is invalid")
        if event["outcome"] not in LEDGER_OUTCOMES:
            raise ValueError("ledger outcome is invalid")
        if not isinstance(event["url_or_route"], str) or "?" in event["url_or_route"]:
            raise ValueError("ledger route must omit query values")
        if not all(type(event[key]) is int and event[key] >= 0 for key in ("bytes_in", "bytes_out")):
            raise ValueError("ledger byte counts must be nonnegative integers")
        if type(event["counts_toward_budget"]) is not bool:
            raise ValueError("ledger budget flag must be boolean")
        if actor.startswith("scanner:") and type(event.get("scanner_child_pid")) is not int:
            raise ValueError("scanner ledger event requires a child PID")
        if event["counts_toward_budget"]:
            started[actor] += 1
    if (not isinstance(counts, dict) or type(total) is not int
            or not all(type(value) is int and value >= 0 for value in counts.values())):
        return "unknown_missing_counts"
    # Existing scope summaries can use names such as validator and recon for
    # Python components; collapse them only for this reconciliation.
    expected = Counter({"python": sum(value for key, value in counts.items()
                                       if not key.startswith("scanner:"))})
    expected.update({key: value for key, value in counts.items()
                     if key.startswith("scanner:")})
    return "reconciled" if started == expected and sum(started.values()) == total else "mismatch"


def assess(record: dict) -> dict:
    """Assess supplied observations; absent per-route evidence stays unknown."""
    if record.get("family") not in FAMILIES:
        raise ValueError("Phase 12 accepts only the two unattended families")
    declared = {_operation(item) for item in record.get("declared_operations", [])}
    observed = record.get("observed_operations")
    route_status = "unknown_no_route_observations" if observed is None else "measured"
    scanner = set()
    python = set()
    if observed is not None:
        for item in observed:
            operation = _operation(item)
            actor = item.get("actor")
            if isinstance(actor, str) and actor.startswith("scanner:"):
                scanner.add(operation)
            elif actor == "python":
                python.add(operation)
            else:
                raise ValueError("observation actor must be python or scanner:<name>")
    summary = record.get("scope_summary") or {}
    counts = summary.get("request_counts_by_component")
    total = summary.get("total_http_requests")
    if isinstance(counts, dict) and type(total) is int and all(
            type(value) is int and value >= 0 for value in counts.values()):
        accounting_status = "reconciled" if sum(counts.values()) == total else "mismatch"
    else:
        accounting_status = "unknown_missing_counts"
    ledger_status = _ledger_status(record, counts, total)
    outcome = record.get("outcome") or {}
    code = outcome.get("reason_code")
    stage = outcome.get("primary_stage")
    if code is not None and code not in ABS_CODES | VAL_CODES:
        raise ValueError("unknown Phase 12 reason code")
    if stage is not None and stage not in STAGES:
        raise ValueError("unknown Phase 12 failure stage")
    return {
        "schema_version": 1,
        "run_id": record.get("run_id"), "family": record["family"],
        "route_coverage_status": route_status,
        "declared_operations": [list(item) for item in sorted(declared)],
        "observed_scanner": [list(item) for item in sorted(scanner)] if observed is not None else None,
        "observed_python": [list(item) for item in sorted(python)] if observed is not None else None,
        "missing_declared": [list(item) for item in sorted(declared - scanner - python)]
        if observed is not None else None,
        "extra_observed": [list(item) for item in sorted((scanner | python) - declared)]
        if observed is not None else None,
        "request_accounting_status": accounting_status,
        "event_ledger_status": ledger_status,
        "total_http_requests": total,
        "request_counts_by_component": counts,
        "reason_code": code, "primary_stage": stage,
        "evidence_grade": outcome.get("evidence_grade"),
    }


def build_report(records: list[dict], source_bytes: bytes) -> dict:
    rows = [assess(item) for item in records]
    return {
        "schema_version": 1,
        "source_sha256": sha256(source_bytes).hexdigest(),
        "run_count": len(rows),
        "route_coverage_statuses": dict(Counter(row["route_coverage_status"] for row in rows)),
        "request_accounting_statuses": dict(Counter(row["request_accounting_status"] for row in rows)),
        "event_ledger_statuses": dict(Counter(row["event_ledger_status"] for row in rows)),
        "reason_codes": dict(Counter(row["reason_code"] for row in rows if row["reason_code"])),
        "failure_stages": dict(Counter(row["primary_stage"] for row in rows if row["primary_stage"])),
        "runs": rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON array of recorded run summaries")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    source = args.input.read_bytes()
    report = build_report(json.loads(source), source)
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        if args.output.exists():
            parser.error("output path already exists")
        args.output.write_text(serialized, encoding="utf-8")
    print(serialized)


if __name__ == "__main__":
    main()
