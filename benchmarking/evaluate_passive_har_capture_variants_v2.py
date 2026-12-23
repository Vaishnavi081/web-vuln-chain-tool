"""Compare passive HAR discovery under controlled capture representations.

The script captures one workflow from the loopback positive-chain fixture,
then changes only the HAR representation before running the existing passive
normalizer and candidate API. It does not invoke a scanner or validator.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evidence.passive_dependencies import infer_passive_dependencies_from_har
from evidence.candidates import analyze_passive_candidates
from fixtures.phase12.export_ticket_handoff import ExportTicketServer
from fixtures.positive_chain.server import PositiveMassAssignmentServer
from web_chain_cli.passive_har_discovery import analyze_har_inputs


_CAPTURE_DELAY_SECONDS = 0.05
_CAPTURE_HANDLE = "har-robustness-owner-4321@example.test"
_CAPTURE_PASSWORD = "local-only-passphrase-4321"
_CAPTURE_LABEL = "routine-marker"


def _json_response(entry: dict) -> dict:
    response = entry.get("response")
    content = response.get("content") if isinstance(response, dict) else None
    return content if isinstance(content, dict) else {}


def _capture_request(origin: str, method: str, path: str, *, payload=None, token=None) -> dict:
    parsed_origin = urlsplit(origin)
    if parsed_origin.hostname != "127.0.0.1":
        raise ValueError("the capture target must be a loopback IPv4 origin")
    connection = http.client.HTTPConnection(
        parsed_origin.hostname, parsed_origin.port, timeout=5,
    )
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if payload is not None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    started = datetime.now(timezone.utc)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        response_body = response.read().decode("utf-8")
        status = response.status
        media_type = response.getheader("Content-Type", "application/json")
    finally:
        connection.close()
    elapsed_ms = max(1, round((datetime.now(timezone.utc) - started).total_seconds() * 1000))
    request = {
        "method": method,
        "url": origin + path,
        "headers": [{"name": key, "value": value} for key, value in headers.items()],
    }
    if payload is not None:
        request["postData"] = {
            "mimeType": "application/json",
            "text": json.dumps(payload, separators=(",", ":")),
        }
    entry = {
        "startedDateTime": started.isoformat().replace("+00:00", "Z"),
        "time": elapsed_ms,
        "request": request,
        "response": {"status": status, "content": {
            "mimeType": media_type,
            "text": response_body,
        }},
    }
    time.sleep(_CAPTURE_DELAY_SECONDS)
    return entry


def _capture_workflow() -> tuple[str, list[dict], PositiveMassAssignmentServer, threading.Thread]:
    server = PositiveMassAssignmentServer(
        ("127.0.0.1", 0), allow_privilege_assignment=True,
    )
    server.next_id = 100000
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    entries = []
    try:
        entries.append(_capture_request(origin, "POST", "/register", payload={
            "email": _CAPTURE_HANDLE,
            "password": _CAPTURE_PASSWORD,
            "role": "customer",
        }))
        entries.append(_capture_request(origin, "POST", "/login", payload={
            "email": _CAPTURE_HANDLE,
            "password": _CAPTURE_PASSWORD,
        }))
        login_response = json.loads(_json_response(entries[-1])["text"])
        token = login_response["access_token"]
        created = _capture_request(
            origin, "POST", "/objects", payload={"label": _CAPTURE_LABEL}, token=token,
        )
        entries.append(created)
        object_id = json.loads(_json_response(created)["text"])["id"]
        entries.append(_capture_request(
            origin, "GET", f"/objects/{object_id}", token=token,
        ))
        return origin, entries, server, thread
    except BaseException:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        raise


def _capture_export_ticket_workflow() -> tuple[str, list[dict], ExportTicketServer,
                                               threading.Thread, str]:
    server = ExportTicketServer(("127.0.0.1", 0))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    try:
        prepare = _capture_request(origin, "POST", "/exports/prepare", payload={})
        ticket = json.loads(_json_response(prepare)["text"])["handoff"]["ticket"]
        download = _capture_request(
            origin, "GET", f"/exports/download/{ticket}",
        )
        return origin, [prepare, download], server, thread, ticket
    except BaseException:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        raise


def _timestamp_text(base: datetime, offset_ms: float, precision: str) -> str:
    value = base + timedelta(milliseconds=offset_ms)
    timespec = "milliseconds" if precision == "milliseconds" else "microseconds"
    return value.isoformat(timespec=timespec).replace("+00:00", "Z")


def _with_timeline(entries: list[dict], offsets_ms: list[float], *, precision: str,
                   duration_ms: int = 1) -> list[dict]:
    result = deepcopy(entries)
    first = datetime.fromisoformat(
        result[0]["startedDateTime"].replace("Z", "+00:00")
    )
    base = first.replace(microsecond=0)
    for entry, offset in zip(result, offsets_ms, strict=True):
        entry["startedDateTime"] = _timestamp_text(base, offset, precision)
        entry["time"] = duration_ms
    return result


def _variant_summary(name: str, description: str, entries: list[dict], directory: Path,
                     origin: str) -> dict:
    har_path = directory / f"{name}.har"
    har_path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}),
                        encoding="utf-8")
    passive = infer_passive_dependencies_from_har(har_path, origin)
    analysis = analyze_passive_candidates(passive)
    reported = analyze_har_inputs([str(har_path)], origin)
    artifact = reported["artifacts"][0]
    candidate_views = [
        {
            "family": candidate["family_hypothesis"],
            "status": candidate["status"],
            "reason_codes": candidate["reason_codes"],
            "validation_eligible": candidate["validation_eligible"],
            "validation_dispatched": candidate["validation_dispatched"],
            "resource_relationship_status": candidate["resource_relationship"]["status"],
            "principal_context_relation": candidate["resource_relationship"][
                "principal_context_relation"
            ],
        }
        for candidate in artifact["candidates"]
    ]
    return {
        "name": name,
        "representation_change": description,
        "entry_count": len(entries),
        "correlation_status_counts": passive.diagnostics["correlation_status_counts"],
        "correlations": [
            {
                "status": item.status,
                "capture_order_relation": item.capture_order_relation,
                "participants": [
                    {
                        "entry_index": participant.entry_index,
                        "location": participant.location,
                        "role": participant.role,
                    }
                    for participant in item.participants
                ],
                "producer_started_at": item.producer_started_at,
                "producer_completed_at": item.producer_completed_at,
                "consumer_started_at": item.consumer_started_at,
            }
            for item in passive.correlations
        ],
        "dependency_candidate_count": passive.diagnostics["dependency_candidate_count"],
        "resource_identity_evidence_count": len(passive.resource_relationships.evidence),
        "candidate_count": len(analysis.proposals),
        "reported_candidate_count": reported["candidate_count"],
        "candidate_details": candidate_views,
        "principal_context_available_observation_count": sum(
            item["principal_context_available"] for item in artifact["observations"]
        ),
        "validation_requests_dispatched": reported["validation_requests_dispatched"],
        "matched_values_retained": passive.diagnostics["matched_reference_values_retained"],
    }


def evaluate() -> dict:
    origin, captured, server, worker = _capture_workflow()
    ticket_server = None
    ticket_worker = None
    try:
        ticket_origin, ticket_entries, ticket_server, ticket_worker, ticket = (
            _capture_export_ticket_workflow()
        )
        base_without_get_body = deepcopy(captured)
        _json_response(base_without_get_body[-1]).pop("text", None)
        no_headers = deepcopy(base_without_get_body)
        for entry in no_headers:
            entry["request"]["headers"] = [
                header for header in entry["request"].get("headers", [])
                if header.get("name", "").casefold() != "authorization"
            ]

        repeated_consumer = deepcopy(base_without_get_body)
        repeated_get = deepcopy(repeated_consumer[-1])
        repeated_consumer.append(repeated_get)

        variants = [
            (
                "captured_full_response_body",
                "Original capture with the protected GET response body retained.",
                captured,
            ),
            (
                "captured_get_body_omitted",
                "Same capture with only the protected GET response body omitted.",
                base_without_get_body,
            ),
            (
                "authorization_headers_omitted",
                "Same body-redacted capture with Authorization header values and names removed.",
                no_headers,
            ),
            (
                "duplicate_read_consumer",
                "Same body-redacted capture with a second read occurrence for the same identifier.",
                repeated_consumer,
            ),
            (
                "microsecond_nonoverlap",
                "Body-redacted evidence with a 1.1 ms producer-to-consumer gap and microsecond timestamps.",
                _with_timeline(base_without_get_body, [0, 10, 20.1, 21.2],
                               precision="microseconds"),
            ),
            (
                "millisecond_rounding_boundary",
                "The same timeline rounded to milliseconds, making producer completion equal consumer start.",
                _with_timeline(base_without_get_body, [0, 10, 20.1, 21.2],
                               precision="milliseconds"),
            ),
            (
                "rapid_request_spacing",
                "Body-redacted evidence with 0.5 ms between the producer and consumer starts.",
                _with_timeline(base_without_get_body, [0, 10, 20, 20.5],
                               precision="microseconds"),
            ),
            (
                "spaced_requests",
                "Body-redacted evidence with 50 ms between the producer and consumer starts.",
                _with_timeline(base_without_get_body, [0, 100, 200, 250],
                               precision="microseconds"),
            ),
        ]
        with tempfile.TemporaryDirectory(prefix="har-capture-robustness-") as temporary:
            directory = Path(temporary)
            results = [
                _variant_summary(name, description, entries, directory, origin)
                for name, description, entries in variants
            ]
            independent_workflow = _variant_summary(
                "independent_export_ticket_workflow",
                "Second fixture with a prepare response ticket consumed in a later download path.",
                ticket_entries,
                directory,
                ticket_origin,
            )
        result = {
            "schema_version": 2,
            "evaluation": "passive_har_capture_robustness_v2",
            "candidate_logic_changed": False,
            "fixture": "fixtures/positive_chain/server.py",
            "workflow": "single-principal object create followed by read",
            "target_scope": "127.0.0.1 loopback only",
            "profile_used": False,
            "scanner_used": False,
            "validation_used": False,
            "capture_entries": len(captured),
            "captured_response_statuses": [entry["response"]["status"] for entry in captured],
            "variants": results,
            "independent_workflow_fixture": "fixtures/phase12/export_ticket_handoff.py",
            "independent_workflow": independent_workflow,
        }
        serialized = json.dumps(result, sort_keys=True)
        secrets_found = any(
            value in serialized
            for value in (_CAPTURE_HANDLE, _CAPTURE_PASSWORD, _CAPTURE_LABEL, ticket)
        )
        result["capture_secrets_written_to_report"] = secrets_found
        if secrets_found:
            raise AssertionError("metrics output contains a captured value")
        return result
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
        if ticket_server is not None:
            ticket_server.shutdown()
            ticket_server.server_close()
        if ticket_worker is not None:
            ticket_worker.join(timeout=2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Write the metrics-only JSON result here")
    args = parser.parse_args()
    result = evaluate()
    output = Path(args.output).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote HAR capture robustness results to {output}")
    print("Variants: " + ", ".join(
        f"{item['name']}={item['candidate_count']} candidate(s)"
        for item in result["variants"]
    ))


if __name__ == "__main__":
    main()
