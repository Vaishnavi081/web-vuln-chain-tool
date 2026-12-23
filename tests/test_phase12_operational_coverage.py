import pytest

from benchmarking.phase12_operational_coverage import assess, build_report


def _record():
    return {
        "run_id": "fixture-run-1", "family": "multi_session_idor_read",
        "declared_operations": [
            {"method": "POST", "route": "/accounts"},
            {"method": "GET", "route": "/records/{id}"},
        ],
        "scope_summary": {"total_http_requests": 2,
                          "request_counts_by_component": {"python": 1, "scanner:katana": 1}},
        "outcome": {"reason_code": "ABS_NO_ROUTE", "primary_stage": "route_discovery",
                    "evidence_grade": "NA"},
    }


def test_missing_per_route_evidence_is_unknown_not_zero_coverage():
    row = assess(_record())
    assert row["route_coverage_status"] == "unknown_no_route_observations"
    assert row["missing_declared"] is None
    assert row["request_accounting_status"] == "reconciled"


def test_declared_observed_and_shared_counter_are_separate_claims():
    record = _record()
    record["observed_operations"] = [
        {"actor": "scanner:katana", "method": "POST", "route": "/accounts"},
        {"actor": "python", "method": "GET", "route": "/health"},
    ]
    record["scope_summary"]["total_http_requests"] = 3
    row = assess(record)
    assert row["missing_declared"] == [["GET", "/records/{id}"]]
    assert row["extra_observed"] == [["GET", "/health"]]
    assert row["request_accounting_status"] == "mismatch"
    report = build_report([record], b"fixed-input")
    assert report["source_sha256"]
    assert report["failure_stages"] == {"route_discovery": 1}


def test_unknown_family_or_reason_code_cannot_be_scored():
    record = _record()
    record["family"] = "new_family"
    with pytest.raises(ValueError):
        assess(record)
    record["family"] = "mass_assignment_to_admin"
    record["outcome"]["reason_code"] = "VAL_GUESSED"
    with pytest.raises(ValueError):
        assess(record)


def test_event_ledger_reconciles_python_and_scanner_requests():
    record = _record()
    base = {"run_id": "fixture-run-1", "target_fingerprint": "fixture-target",
            "method": "GET", "url_or_route": "/health", "outcome": "ok",
            "bytes_in": 12, "bytes_out": 0, "ts": "2026-01-01T00:00:00Z",
            "counts_toward_budget": True}
    record["ledger_events"] = [
        {**base, "actor": "python"},
        {**base, "actor": "scanner:katana", "scanner_child_pid": 42},
    ]
    assert assess(record)["event_ledger_status"] == "reconciled"
    record["ledger_events"][1]["url_or_route"] = "/health?token=private"
    with pytest.raises(ValueError):
        assess(record)
