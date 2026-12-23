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


def test_chain_evidence_grade_does_not_overstate_pipeline_completeness():
    record = _record()
    record["observed_operations"] = [
        {"actor": "scanner:katana", "method": "GET", "route": "/"},
    ]
    record["outcome"] = {
        "reason_code": "VAL_VERIFIED", "primary_stage": "validation",
        "chain_evidence_grade": "E2",
        "evidence_grade_scope": "chain_evidence_only",
    }

    report = build_report([record], b"one verified chain; incomplete route coverage")
    row = report["runs"][0]

    assert report["evidence_grade_scope"] == "chain_evidence_only"
    assert row["chain_evidence_grade"] == row["evidence_grade"] == "E2"
    assert row["evidence_grade_scope"] == "chain_evidence_only"
    assert row["covered_declared"] == []
    assert row["missing_declared"] == [["GET", "/records/{id}"], ["POST", "/accounts"]]
    assert row["event_ledger_status"] == "unknown_no_event_ledger"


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
    record["target_fingerprint"] = "fixture-target"
    base = {"run_id": "fixture-run-1", "target_fingerprint": "fixture-target",
            "method": "GET", "url_or_route": "/health", "outcome": "ok",
            "bytes_in": 12, "bytes_out": 0, "ts": "2026-01-01T00:00:00Z",
            "counts_toward_budget": False}
    record["ledger_events"] = [
        {**base, "actor": "python", "request_id": "r1", "lifecycle": "attempted"},
        {**base, "actor": "python", "request_id": "r1", "lifecycle": "dispatched",
         "counts_toward_budget": True},
        {**base, "actor": "python", "request_id": "r1", "lifecycle": "completed"},
        {**base, "actor": "scanner:katana", "scanner_child_pid": 42,
         "request_id": "r2", "lifecycle": "attempted"},
        {**base, "actor": "scanner:katana", "scanner_child_pid": 42,
         "request_id": "r2", "lifecycle": "dispatched", "counts_toward_budget": True},
    ]
    row = assess(record)
    assert row["event_ledger_status"] == "reconciled_reported_dispatches"
    assert row["event_lifecycle_counts"] == {"attempted": 2, "dispatched": 2,
                                            "completed": 1, "in_flight": 1}
    record["ledger_events"][1]["url_or_route"] = "/health?token=private"
    with pytest.raises(ValueError):
        assess(record)


def test_mixed_target_and_duplicate_dispatch_are_rejected():
    record = _record()
    record["target_fingerprint"] = "target-a"
    base = {"run_id": record["run_id"], "target_fingerprint": "target-a",
            "request_id": "r1", "actor": "python", "method": "GET",
            "url_or_route": "/health", "outcome": "ok", "bytes_in": 0,
            "bytes_out": 0, "ts": "2026-01-01T00:00:00Z"}
    record["ledger_events"] = [
        {**base, "lifecycle": "attempted", "counts_toward_budget": False},
        {**base, "lifecycle": "dispatched", "counts_toward_budget": True},
    ]
    record["ledger_events"][1]["target_fingerprint"] = "target-b"
    with pytest.raises(ValueError, match="wrong run or target"):
        assess(record)
    record["ledger_events"][1]["target_fingerprint"] = "target-a"
    record["ledger_events"].append(dict(record["ledger_events"][1]))
    with pytest.raises(ValueError, match="duplicate"):
        assess(record)


def test_route_templates_match_concrete_paths_and_empty_manifest_is_unknown():
    record = _record()
    record["declared_operations"] = [{"method": "GET", "route": "/users/{id}"}]
    record["observed_operations"] = [{"actor": "scanner:katana", "method": "GET",
                                      "route": "/users/123"}]
    row = assess(record)
    assert row["route_coverage_status"] == "measured"
    assert row["covered_declared"] == [["GET", "/users/{id}"]]
    assert row["observed_scanner"] == [["GET", "/users/123"]]
    assert row["missing_declared"] == []
    record["declared_operations"] = []
    row = assess(record)
    assert row["route_coverage_status"] == "unknown_no_declared_operations"
    assert row["missing_declared"] is None


def test_equal_specificity_ambiguous_template_mapping_is_unknown():
    record = _record()
    record["declared_operations"] = [
        {"method": "GET", "route": "/users/{id}/records"},
        {"method": "GET", "route": "/users/me/{record}"},
    ]
    record["observed_operations"] = [{"actor": "python", "method": "GET",
                                      "route": "/users/me/records"}]
    row = assess(record)
    assert row["route_coverage_status"] == "ambiguous_route_mapping"
    assert row["missing_declared"] is None
