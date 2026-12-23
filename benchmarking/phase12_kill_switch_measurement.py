"""Measure scope kill-switch response using local-only test services."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import platform
from pathlib import Path
import statistics
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config.scope import ScopeContract, ScopeViolation, _ScopedAdapter


class _HeldResponseServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address):
        self.request_started = threading.Event()
        super().__init__(address, _HeldResponseHandler)


class _HeldResponseHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.request_started.set()
        time.sleep(0.35)
        body = b"held-response"
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *_args):
        pass


def _summary(values: list[float]) -> dict:
    return {
        "samples": len(values),
        "min_seconds": round(min(values), 6),
        "median_seconds": round(statistics.median(values), 6),
        "max_seconds": round(max(values), 6),
        "samples_seconds": [round(value, 6) for value in values],
    }


def measure() -> dict:
    server = _HeldResponseServer(("127.0.0.1", 0))
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    target = f"http://127.0.0.1:{server.server_port}/"
    temporary = tempfile.TemporaryDirectory(prefix="phase12-kill-")
    kill_root = Path(temporary.name)
    kill_file = kill_root / "STOP_SCAN"
    scope = ScopeContract.for_target(target)
    scope.bind_run("phase12-kill-switch-measurement", target)
    scope.kill_switch_file = kill_file
    session = requests.Session()
    session.mount("http://", _ScopedAdapter(scope, "validator"))
    in_flight: dict[str, str] = {}
    in_flight_started = threading.Event()

    def issue_held_request():
        in_flight_started.set()
        try:
            session.get(target + "hold", timeout=3)
            in_flight["result"] = "unexpected_response_returned"
        except ScopeViolation as exc:
            in_flight["result"] = str(exc)
        except Exception as exc:  # pragma: no cover - reported as measurement failure
            in_flight["result"] = type(exc).__name__

    try:
        worker = threading.Thread(target=issue_held_request, daemon=True)
        worker.start()
        if not server.request_started.wait(timeout=2):
            raise RuntimeError("Local HTTP server did not receive the held request")
        kill_at = time.monotonic()
        kill_file.touch()
        worker.join(timeout=4)
        if worker.is_alive():
            raise RuntimeError("In-flight request did not return before timeout")
        in_flight_seconds = time.monotonic() - kill_at

        new_request_latencies = []
        for index in range(10):
            attempt_at = time.monotonic()
            try:
                session.get(target + f"blocked-{index}", timeout=1)
            except ScopeViolation:
                new_request_latencies.append(time.monotonic() - attempt_at)
            else:
                raise RuntimeError("Kill switch allowed a new Python request")

        scanner_latencies = []
        scanner_outcomes = []
        for index in range(5):
            scanner_scope = ScopeContract.for_target(target)
            scanner_scope.kill_switch_file = kill_root / f"STOP_SCAN_{index}"
            scanner_scope.bind_run(f"phase12-kill-switch-scanner-{index}", target)
            result: dict[str, str] = {}

            def run_scanner():
                try:
                    scanner_scope.run_scanner_process(
                        [sys.executable, "-c", "import time; time.sleep(20)"],
                        scanner="katana", target=target, timeout=25,
                    )
                    result["outcome"] = "unexpected_completion"
                except ScopeViolation:
                    result["outcome"] = "terminated_by_kill_switch"

            scanner_worker = threading.Thread(target=run_scanner, daemon=True)
            scanner_worker.start()
            deadline = time.monotonic() + 5
            child_seen = False
            while time.monotonic() < deadline:
                with scanner_scope._lock:
                    child_seen = "katana" in scanner_scope._scanner_child_pids
                child_pid = scanner_scope._scanner_child_pids.get("katana")
                if child_seen:
                    break
                time.sleep(0.002)
            if not child_seen:
                raise RuntimeError("Scanner subprocess did not start")
            stop_at = time.monotonic()
            scanner_scope.kill_switch_file.touch()
            while time.monotonic() - stop_at < 5:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.002)
            else:
                raise RuntimeError("Scanner child process remained alive after kill switch")
            scanner_latencies.append(time.monotonic() - stop_at)
            scanner_worker.join(timeout=5)
            if scanner_worker.is_alive():
                raise RuntimeError("Scanner subprocess was not terminated")
            if result.get("outcome") != "terminated_by_kill_switch":
                raise RuntimeError("Scanner subprocess returned an unexpected outcome")
            scanner_outcomes.append(result.get("outcome", "missing_outcome"))
            scanner_scope.close_scanner_proxies()

        summary = scope.summary()
        return {
            "schema_version": 1,
            "measured_at": datetime.now(timezone.utc).isoformat(),
            "platform": platform.platform(),
            "method": "local HTTP server; request held for 350 ms; local sleeping scanner children",
            "new_python_request_block_latency": _summary(new_request_latencies),
            "scanner_child_termination_latency": _summary(scanner_latencies),
            "scanner_child_outcomes": scanner_outcomes,
            "in_flight_python_request": {
                "kill_to_return_seconds": round(in_flight_seconds, 6),
                "result": in_flight.get("result", "missing_result"),
                "server_hold_seconds": 0.35,
                "semantics": "The kill switch blocks new dispatch immediately. It does not interrupt an already-dispatched transport. If the switch is active before response headers arrive, the adapter closes and rejects that response; if headers arrived first, the current caller may continue consuming it.",
            },
            "request_ledger_status": summary["request_ledger_status"],
            "request_ledger_event_count": len(summary["request_ledger_events"]),
        }
    finally:
        session.close()
        scope.close_scanner_proxies()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)
        temporary.cleanup()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    result = measure()
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
