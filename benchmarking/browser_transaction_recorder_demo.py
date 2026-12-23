"""Capture and analyze one local browser workflow through the product recorder."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fixtures.browser_workflow_demo import BrowserWorkflowServer
from benchmarking.profile_free_transfer_robustness_eval_v1 import _source_fingerprint
from web_chain_cli.browser_recorder import BrowserTransactionRecorder, _write_new_private
from web_chain_cli.passive_har_discovery import analyze_har_inputs


def run(output: Path, result_path: Path, browser_channel: str | None = "chrome") -> dict:
    from playwright.sync_api import sync_playwright

    source_fingerprint = _source_fingerprint()
    frozen_manifest_path = ROOT / "data/profile_free_transfer_v1/robustness/runs/robustness-01/freeze-manifest.json"
    if not frozen_manifest_path.is_file():
        raise RuntimeError("The prior frozen discovery manifest is unavailable")
    expected_fingerprint = json.loads(frozen_manifest_path.read_text(encoding="utf-8")).get("source_fingerprint")
    if source_fingerprint != expected_fingerprint:
        raise RuntimeError("Relationship reasoning no longer matches the frozen six-case evaluation")
    server = BrowserWorkflowServer(("127.0.0.1", 0))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    browser = None
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        with sync_playwright() as playwright:
            options = {"headless": True}
            if browser_channel:
                options["channel"] = browser_channel
            browser = playwright.chromium.launch(**options)
            try:
                page = browser.new_page()
                recorder = BrowserTransactionRecorder(origin + "/", "local-operator-a", "local-browser-session-a")
                recorder.attach(page)
                page.goto(origin + "/", wait_until="domcontentloaded")
                page.locator("#login").click()
                page.get_by_text("session established").wait_for()
                page.locator("#create").click()
                page.get_by_text("archive created").wait_for()
                page.locator("#read").click()
                page.wait_for_function("document.querySelector('#result').textContent.startsWith('ARC-')")
                manifest = recorder.write(output)
                analysis = analyze_har_inputs([output], origin + "/")
                artifact = analysis["artifacts"][0]
                diagnostics = artifact["diagnostics"]
                if diagnostics.get("dependency_count") != 1 or len(artifact["interaction_links"]) != 1:
                    raise RuntimeError("Frozen analyzer did not recover the predeclared create-to-read handoff")
                if analysis["profile_used"] or analysis["validation_requests_dispatched"] != 0:
                    raise RuntimeError("Recorder demo crossed the passive analysis boundary")
                if _source_fingerprint() != source_fingerprint:
                    raise RuntimeError("Frozen relationship reasoning changed during the recorder run")
                result = {
                    "schema_version": 1,
                    "experiment": "browser_transaction_recorder_v1",
                    "application": "independent local archive workflow fixture",
                    "workflow_ground_truth": [
                        "The browser submits a login form through an actual same-origin JSON request.",
                        "The browser creates an archive through an actual same-origin JSON request.",
                        "The page consumes the created archive reference in a later GET query request.",
                    ],
                    "recorder_artifact": {
                        "name": manifest["artifact_name"],
                        "sha256": manifest["artifact_sha256"],
                        "browser_dispatched_request_count": manifest["browser_dispatched_request_count"],
                        "observed_response_count": manifest["observed_response_count"],
                        "completed_request_count": manifest["completed_request_count"],
                        "route_hint_count": manifest["route_hint_count"],
                    },
                    "frozen_discovery_source_fingerprint": source_fingerprint,
                    "unchanged_analyzer_result": {
                        "profile_used": analysis["profile_used"],
                        "operations_normalized": artifact["operation_count"],
                        "dependency_count": diagnostics["dependency_count"],
                        "interaction_link_count": len(artifact["interaction_links"]),
                        "principal_context_count": len(artifact["principal_context_evidence"]),
                        "security_candidate_count": len(artifact["candidates"]),
                        "validation_requests_dispatched": analysis["validation_requests_dispatched"],
                    },
                    "interpretation": (
                        "The browser recorder supplied a captured value-flow relationship to the frozen analyzer. "
                        "The analyzer retained it as an interaction link and did not promote it to a security candidate."
                    ),
                }
                result["result_sha256"] = hashlib.sha256(
                    json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                _write_new_private(result_path, (json.dumps(result, indent=2) + "\n").encode("utf-8"))
                return result
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New sanitized HAR output path")
    parser.add_argument("--result", type=Path, help="New metrics JSON path, defaults beside the HAR")
    parser.add_argument("--browser-channel", choices=("chrome", "msedge"), default="chrome")
    args = parser.parse_args(argv)
    result_path = args.result or args.output.with_name(args.output.stem + ".result.json")
    try:
        result = run(args.output, result_path, args.browser_channel)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
