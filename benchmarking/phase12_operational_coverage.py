"""Read-only Phase 12 coverage and accounting assessment of recorded runs."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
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
LIFECYCLE = ("attempted", "dispatched", "completed")
_PARAMETER = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}\Z")


def _operation(item: dict, *, template: bool = False) -> tuple[str, str]:
    method = item.get("method")
    route = item.get("route")
    if (not isinstance(method, str) or not isinstance(route, str)
            or not method.isalpha() or not route.startswith("/")
            or urlsplit(route).query or urlsplit(route).fragment
            or "//" in route or (not template and ("{" in route or "}" in route))):
        raise ValueError("operations require a method and query-free route path")
    if template and any(("{" in part or "}" in part) and not _PARAMETER.fullmatch(part)
                        for part in route.strip("/").split("/")):
        raise ValueError("route parameters must occupy a complete path segment")
    return method.upper(), route


def _route_match(declared: tuple[str, str], observed: tuple[str, str]) -> bool:
    if declared[0] != observed[0]:
        return False
    left = declared[1].strip("/").split("/")
    right = observed[1].strip("/").split("/")
    return len(left) == len(right) and all(
        _PARAMETER.fullmatch(a) or a == b for a, b in zip(left, right)
    )


def _route_specificity(operation: tuple[str, str]) -> int:
    return sum(not _PARAMETER.fullmatch(part)
               for part in operation[1].strip("/").split("/"))


def _map_observation(operation: tuple[str, str], declared: set[tuple[str, str]]):
    matches = [candidate for candidate in declared if _route_match(candidate, operation)]
    if not matches:
        return "extra", None
    strongest = max(_route_specificity(candidate) for candidate in matches)
    best = [candidate for candidate in matches if _route_specificity(candidate) == strongest]
    return ("matched", best[0]) if len(best) == 1 else ("ambiguous", None)


def _ledger_status(record: dict, counts: dict | None, total: int | None) -> dict:
    events = record.get("ledger_events")
    if events is None:
        return {"status": "unknown_no_event_ledger", "attempted": None,
                "dispatched": None, "completed": None, "in_flight": None}
    if not isinstance(events, list):
        raise ValueError("ledger_events must be a list")
    fingerprint = record.get("target_fingerprint")
    if not isinstance(fingerprint, str) or not fingerprint.strip():
        raise ValueError("event ledger requires a run-level target fingerprint")
    requests = {}
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("ledger event must be an object")
        required = {"run_id", "target_fingerprint", "request_id", "lifecycle",
                    "actor", "method", "url_or_route", "outcome", "bytes_in",
                    "bytes_out", "ts", "counts_toward_budget"}
        if not required <= set(event):
            raise ValueError("ledger event lacks required fields")
        if event["run_id"] != record.get("run_id") or event["target_fingerprint"] != fingerprint:
            raise ValueError("ledger event has wrong run or target")
        request_id = event["request_id"]
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("ledger request_id is required")
        lifecycle = event["lifecycle"]
        if lifecycle not in LIFECYCLE:
            raise ValueError("ledger lifecycle is invalid")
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
        if event["counts_toward_budget"] != (lifecycle == "dispatched"):
            raise ValueError("only a dispatch consumes the request budget")
        if actor.startswith("scanner:") and type(event.get("scanner_child_pid")) is not int:
            raise ValueError("scanner ledger event requires a child PID")
        identity = (actor, event["method"], event["url_or_route"],
                    event.get("scanner_child_pid"))
        prior = requests.setdefault(request_id, {"identity": identity, "stages": []})
        if prior["identity"] != identity:
            raise ValueError("request lifecycle changed actor, method, or route")
        stages = prior["stages"]
        if lifecycle in stages or (stages and LIFECYCLE.index(lifecycle) <= LIFECYCLE.index(stages[-1])):
            raise ValueError("duplicate or out-of-order request lifecycle event")
        if lifecycle == "dispatched" and stages != ["attempted"]:
            raise ValueError("dispatch requires one prior attempt")
        if lifecycle == "completed" and stages != ["attempted", "dispatched"]:
            raise ValueError("completion requires one prior dispatch")
        stages.append(lifecycle)
    dispatched = Counter(item["identity"][0] for item in requests.values()
                         if "dispatched" in item["stages"])
    counts_out = {"attempted": len(requests), "dispatched": sum(dispatched.values()),
                  "completed": sum("completed" in item["stages"] for item in requests.values()),
                  "in_flight": sum(item["stages"] == ["attempted", "dispatched"]
                                   for item in requests.values())}
    if (not isinstance(counts, dict) or type(total) is not int
            or not all(type(value) is int and value >= 0 for value in counts.values())):
        return {"status": "unknown_missing_counts", **counts_out}
    # Existing scope summaries can use names such as validator and recon for
    # Python components; collapse them only for this reconciliation.
    expected = Counter({"python": sum(value for key, value in counts.items()
                                       if not key.startswith("scanner:"))})
    expected.update({key: value for key, value in counts.items()
                     if key.startswith("scanner:")})
    return {"status": ("reconciled_reported_dispatches"
                       if dispatched == expected and sum(dispatched.values()) == total
                       else "mismatch"), **counts_out}


def assess(record: dict) -> dict:
    """Assess supplied observations; absent per-route evidence stays unknown."""
    if record.get("family") not in FAMILIES:
        raise ValueError("Phase 12 accepts only the two unattended families")
    declared_items = record.get("declared_operations")
    if declared_items is not None and not isinstance(declared_items, list):
        raise ValueError("declared_operations must be a list")
    declared = {_operation(item, template=True) for item in (declared_items or [])}
    observed = record.get("observed_operations")
    if observed is not None and not isinstance(observed, list):
        raise ValueError("observed_operations must be a list")
    route_status = ("unknown_no_declared_operations" if not declared
                    else "unknown_no_route_observations" if observed is None else "measured")
    scanner = set()
    python = set()
    covered = set()
    extra = set()
    ambiguous = set()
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
            if declared:
                status, matched = _map_observation(operation, declared)
                if status == "matched":
                    covered.add(matched)
                elif status == "extra":
                    extra.add(operation)
                else:
                    ambiguous.add(operation)
        if ambiguous and declared:
            route_status = "ambiguous_route_mapping"
    summary = record.get("scope_summary") or {}
    counts = summary.get("request_counts_by_component")
    total = summary.get("total_http_requests")
    if isinstance(counts, dict) and type(total) is int and all(
            type(value) is int and value >= 0 for value in counts.values()):
        accounting_status = "reconciled" if sum(counts.values()) == total else "mismatch"
    else:
        accounting_status = "unknown_missing_counts"
    ledger = _ledger_status(record, counts, total)
    outcome = record.get("outcome") or {}
    code = outcome.get("reason_code")
    stage = outcome.get("primary_stage")
    if code is not None and code not in ABS_CODES | VAL_CODES:
        raise ValueError("unknown Phase 12 reason code")
    if stage is not None and stage not in STAGES:
        raise ValueError("unknown Phase 12 failure stage")
    chain_grade = outcome.get("chain_evidence_grade", outcome.get("evidence_grade"))
    return {
        "schema_version": 1,
        "run_id": record.get("run_id"), "family": record["family"],
        "route_coverage_status": route_status,
        "declared_operations": [list(item) for item in sorted(declared)],
        "observed_scanner": [list(item) for item in sorted(scanner)] if observed is not None else None,
        "observed_python": [list(item) for item in sorted(python)] if observed is not None else None,
        "covered_declared": [list(item) for item in sorted(covered)] if route_status == "measured" else None,
        "missing_declared": [list(item) for item in sorted(declared - covered)]
        if route_status == "measured" else None,
        "extra_observed": [list(item) for item in sorted(extra)]
        if route_status == "measured" else None,
        "ambiguous_observed": [list(item) for item in sorted(ambiguous)],
        "request_accounting_status": accounting_status,
        "event_ledger_status": ledger["status"],
        "event_lifecycle_counts": {key: value for key, value in ledger.items() if key != "status"},
        "accounting_claim": "supplied_records_consistent_only",
        "total_http_requests": total,
        "request_counts_by_component": counts,
        "reason_code": code, "primary_stage": stage,
        # This grade evaluates evidence for the proposed chain only. Route
        # coverage and request-ledger status above remain separate measures;
        # it is not a pipeline completeness score.
        "chain_evidence_grade": chain_grade,
        "evidence_grade_scope": "chain_evidence_only",
        # Keep the old field for existing Phase 12 report consumers.
        "evidence_grade": chain_grade,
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
        "evidence_grade_scope": "chain_evidence_only",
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
