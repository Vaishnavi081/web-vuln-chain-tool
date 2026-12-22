from pathlib import Path
import json
import sys
import threading
import time
from unittest.mock import MagicMock

import pytest
from requests import Request

from config.scope import ScopeContract, ScopeViolation, _ScopedAdapter


def test_nuclei_scanner_args_bound_severity_and_tags():
    args = ScopeContract.for_target("https://example.test/").scanner_args(
        "nuclei", "https://example.test/"
    )
    assert args[args.index("-severity") + 1] == "critical,high"
    assert "-tags" in args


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
