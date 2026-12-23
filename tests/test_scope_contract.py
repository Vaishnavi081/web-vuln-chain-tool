from pathlib import Path
import json
import sys
import threading
import time
from unittest.mock import MagicMock

import pytest
from requests import Request

from config.scope import (
    RequestBudgetExhausted,
    ResponseLimitExceeded,
    ScannerRequestBudgetExhausted,
    ScopeDeadlineExceeded,
    ScopeContract,
    ScopeViolation,
    _ScopedAdapter,
)


def test_nuclei_scanner_args_bound_severity_and_tags():
    contract = ScopeContract.for_target("https://example.test/")
    try:
        args = contract.scanner_args("nuclei", "https://example.test/")
        assert args[args.index("-severity") + 1] == "critical,high"
        assert "-tags" in args
        assert "-p" in args and "-pi" in args
        assert args[args.index("-pt") + 1] == "http"
    finally:
        contract.close_scanner_proxies()


def test_scanner_cap_preserves_configured_validation_requests():
    contract = ScopeContract(
        allowed_origins=frozenset({"https://example.test:443"}),
        max_total_http_requests=5,
        requests_per_second=100,
        validation_reserve_requests=2,
    )
    contract._before_request("GET", "https://example.test/preflight", "preflight")
    contract._before_request("GET", "https://example.test/one", "scanner:katana")
    contract._before_request("GET", "https://example.test/two", "scanner:ffuf")

    with pytest.raises(ScannerRequestBudgetExhausted):
        contract._before_request("GET", "https://example.test/three", "scanner:nuclei")

    assert contract.budget_exhausted is False
    assert contract.scanner_budget_exhausted is True
    contract._before_request("GET", "https://example.test/validation-one", "validator")
    contract._before_request("GET", "https://example.test/validation-two", "validator")
    with pytest.raises(RequestBudgetExhausted):
        contract._before_request("GET", "https://example.test/over-budget", "validator")
    assert contract.summary()["total_http_requests"] == 5


def test_scope_file_loads_shared_budget_and_validation_reserve(tmp_path):
    config = tmp_path / "scope.yaml"
    config.write_text(
        "version: 1\n"
        "allowed_origins: [https://example.test]\n"
        "limits:\n"
        "  total_http_requests: 14\n"
        "  requests_per_second: 3\n"
        "  validation_reserve_requests: 10\n",
        encoding="utf-8",
    )

    contract = ScopeContract.load(config)
    assert contract.max_total_http_requests == 14
    assert contract.requests_per_second == 3
    assert contract.validation_reserve_requests == 10
    assert contract.summary()["validation_request_reserve"] == 10


def test_response_byte_limits_apply_per_response_and_run_total():
    contract = ScopeContract(
        allowed_origins=frozenset({"https://example.test:443"}),
        max_total_http_requests=20,
        requests_per_second=100,
        max_response_bytes=4,
        max_total_response_bytes=6,
    )
    contract.record_response_bytes(3, 3, "validator")
    with pytest.raises(ResponseLimitExceeded, match="per_response"):
        contract.record_response_bytes(2, 5, "validator")

    other = ScopeContract(
        allowed_origins=frozenset({"https://example.test:443"}),
        max_total_http_requests=20,
        requests_per_second=100,
        max_response_bytes=4,
        max_total_response_bytes=6,
    )
    other.record_response_bytes(3, 3, "validator")
    with pytest.raises(ResponseLimitExceeded, match="run_total"):
        other.record_response_bytes(4, 4, "scanner:katana")


def test_scope_deadline_stops_new_requests():
    contract = ScopeContract(
        allowed_origins=frozenset({"https://example.test:443"}),
        max_total_http_requests=20,
        requests_per_second=100,
        max_run_seconds=1,
    )
    contract._run_started_at = time.monotonic() - 2
    with pytest.raises(ScopeDeadlineExceeded):
        contract._before_request("GET", "https://example.test/", "validator")


def test_kill_switch_aborts_rate_limit_wait_without_consuming_budget(tmp_path, monkeypatch):
    kill_file = tmp_path / "kill.flag"
    audit_file = tmp_path / "audit.jsonl"
    contract = ScopeContract(
        allowed_origins=frozenset({"https://example.test:443"}),
        python_requests_per_second=0.2,  # 5s interval after first request
        max_python_http_requests=5,
        kill_switch_file=kill_file,
        audit_log_file=audit_file,
    )
    contract._before_request("GET", "https://example.test/first", "validator")
    assert contract.summary()["python_http_requests"] == 1

    entered_wait = threading.Event()
    original_sleep = contract._sleep_interruptible

    def observed_sleep(delay, component):
        entered_wait.set()
        return original_sleep(delay, component)

    monkeypatch.setattr(contract, "_sleep_interruptible", observed_sleep)

    def activate_kill():
        assert entered_wait.wait(timeout=1)
        kill_file.write_text("stop", encoding="utf-8")

    killer = threading.Thread(target=activate_kill)
    killer.start()
    started = time.monotonic()
    with pytest.raises(ScopeViolation, match="kill switch"):
        contract._before_request("GET", "https://example.test/second", "validator")
    killer.join(timeout=1)
    assert not killer.is_alive()
    assert entered_wait.is_set()
    assert time.monotonic() - started < 1.0
    assert contract.summary()["python_http_requests"] == 1


def test_in_flight_kill_switch_discards_response(tmp_path, monkeypatch):
    kill_file = tmp_path / "kill.flag"
    audit_file = tmp_path / "audit.jsonl"
    contract = ScopeContract(
        allowed_origins=frozenset({"https://example.test:443"}),
        kill_switch_file=kill_file,
        audit_log_file=audit_file,
    )
    adapter = _ScopedAdapter(contract, "validator")
    mock_response = MagicMock()
    mock_response.status_code = 200

    def fake_super_send(_self, _request, **_kwargs):
        kill_file.write_text("stop", encoding="utf-8")
        return mock_response

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", fake_super_send)
    prepared = Request("GET", "https://example.test/item").prepare()
    with pytest.raises(ScopeViolation, match="in-flight"):
        adapter.send(prepared)
    mock_response.close.assert_called_once()
    events = [json.loads(line) for line in audit_file.read_text().splitlines()]
    assert [event["event"] for event in events].count("request_finished") == 1
    ledger = contract.summary()
    assert ledger["request_ledger_status"] == "complete"
    completion = next(event for event in ledger["request_ledger_events"]
                      if event["event"] == "request_completed")
    assert completion["outcome"] == "cancelled"
    assert completion["error"] == "in_flight_kill_switch"


def test_scanner_spawn_failure_is_recorded(tmp_path, monkeypatch):
    def fail_spawn(*_args, **_kwargs):
        raise FileNotFoundError("scanner executable unavailable")

    monkeypatch.setattr("config.scope.subprocess.Popen", fail_spawn)
    contract = ScopeContract.for_target("https://example.test/")
    contract.audit_log_file = tmp_path / "audit.jsonl"
    with pytest.raises(FileNotFoundError):
        contract.run_scanner_process(
            ["missing-scanner"], scanner="katana", target="https://example.test/",
            timeout=5,
        )
    assert contract.summary()["scanner_runs"][0]["outcome"] == "FileNotFoundError"
    events = [json.loads(line) for line in contract.audit_log_file.read_text().splitlines()]
    assert any(event["event"] == "scanner_process_finished"
               and event["outcome"] == "FileNotFoundError" for event in events)


def test_scanner_run_recorded_in_summary():
    contract = ScopeContract.for_target("https://example.test/")
    contract.run_scanner_process(
        [sys.executable, "-c", "pass"],
        scanner="katana",
        target="https://example.test/",
        timeout=5,
    )
    summary = contract.summary()
    assert len(summary["scanner_runs"]) == 1
    assert summary["scanner_runs"][0]["scanner"] == "katana"
    assert summary["scanner_runs"][0]["outcome"] == "completed"
    assert summary["scanner_runs"][0]["return_code"] == 0
