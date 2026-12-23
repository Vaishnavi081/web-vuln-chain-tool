"""Capture and score a profile-free transfer run against a local black-box app."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from threading import Thread
from urllib.parse import parse_qsl, urlsplit

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fixtures.discovery_transfer_query import ParcelRegistryServer  # noqa: E402
from web_chain_cli.passive_har_discovery import analyze_har_inputs  # noqa: E402


GROUND_TRUTH_PATH = ROOT / "data/profile_free_transfer_v1/ground-truth.json"
DEFAULT_OUTPUT_DIR = ROOT / "data/profile_free_transfer_v1/runs/transfer-01"
REQUEST_LIMIT = 6
MAX_RESPONSE_BYTES = 16 * 1024
SOURCE_PATHS = (
    ROOT / "normalize/imported_specs.py",
    ROOT / "evidence/passive_dependencies.py",
    ROOT / "evidence/interaction_links.py",
    ROOT / "evidence/candidates.py",
    ROOT / "evidence/records.py",
)


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _write_new(path: Path, value: object) -> str:
    payload = _json_bytes(value)
    with path.open("xb") as stream:
        stream.write(payload)
    return sha256(payload).hexdigest()


def _hash_sources() -> str:
    digest = sha256()
    for path in SOURCE_PATHS:
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _read_ground_truth() -> tuple[dict, bytes]:
    if (not GROUND_TRUTH_PATH.is_file()
            or GROUND_TRUTH_PATH.stat().st_mtime_ns > time.time_ns()):
        raise ValueError("ground truth must be frozen before capture starts")
    raw = GROUND_TRUTH_PATH.read_bytes()
    value = json.loads(raw)
    if (value.get("schema_version") != 1
            or value.get("dataset_id") != "profile-free-transfer-query-v1"
            or not isinstance(value.get("relationships"), list)):
        raise ValueError("unsupported transfer ground truth")
    return value, raw


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _har_entry(method: str, url: str, body: dict | None, token: str | None) -> dict:
    headers = [{"name": "Content-Type", "value": "application/json"}]
    if token:
        headers.append({"name": "Authorization", "value": f"Bearer {token}"})
    started = _now()
    response = requests.request(
        method, url, json=body, headers={item["name"]: item["value"] for item in headers},
        timeout=2,
    )
    completed = datetime.now(timezone.utc)
    response_body = response.text
    if len(response_body.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise RuntimeError("local fixture response exceeded the capture limit")
    query = [{"name": name, "value": value}
             for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    encoded_body = json.dumps(body, separators=(",", ":")) if body is not None else None
    request = {
        "method": method,
        "url": url,
        "headers": headers,
        "queryString": query,
        "cookies": [],
        "headersSize": -1,
        "bodySize": len(encoded_body.encode("utf-8")) if encoded_body else 0,
    }
    if encoded_body is not None:
        request["postData"] = {
            "mimeType": "application/json",
            "text": encoded_body,
            "params": [],
        }
    return {
        "startedDateTime": started,
        "time": max(0.001, (completed - datetime.fromisoformat(started)).total_seconds() * 1000),
        "request": request,
        "response": {
            "status": response.status_code,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"size": len(response_body.encode("utf-8")),
                        "mimeType": "application/json", "text": response_body},
            "headersSize": -1,
            "bodySize": len(response_body.encode("utf-8")),
        },
        "cache": {},
        "timings": {
            "send": 0,
            "wait": max(
                0.001,
                (completed - datetime.fromisoformat(started)).total_seconds() * 1000,
            ),
            "receive": 0,
        },
    }


def capture(output_dir: Path = DEFAULT_OUTPUT_DIR) -> dict:
    truth, truth_bytes = _read_ground_truth()
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=False)
    server = ParcelRegistryServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    entries = []
    responses = []
    dispatched = 0

    def send(method: str, route: str, body: dict | None = None,
             token: str | None = None) -> dict:
        nonlocal dispatched
        dispatched += 1
        if dispatched > REQUEST_LIMIT:
            raise RuntimeError("transfer capture exceeded its request budget")
        entry = _har_entry(method, origin + route, body, token)
        entries.append(entry)
        response = entry["response"]
        responses.append({"method": method, "route": urlsplit(origin + route).path,
                          "status": response["status"]})
        return json.loads(response["content"]["text"])

    try:
        owner = {"alias": "owner-probe", "credential": "local-test-owner-credential"}
        actor = {"alias": "actor-probe", "credential": "local-test-actor-credential"}
        for account in (owner, actor):
            send("POST", "/v4/enrollment", account)
        owner_login = send("POST", "/v4/access-context", owner)
        actor_login = send("POST", "/v4/access-context", actor)
        owner_token = owner_login["session"]["access_token"]
        actor_token = actor_login["session"]["access_token"]
        send("POST", "/v4/parcel-registry", {"label": "transfer-evaluation"}, owner_token)
        created = json.loads(entries[-1]["response"]["content"]["text"])
        manifest_ref = created["manifest"]["ref"]
        read_route = "/v4/parcel-inspector?manifestRef=" + manifest_ref
        read_entry = _har_entry("GET", origin + read_route, None, actor_token)
        dispatched += 1
        if dispatched > REQUEST_LIMIT:
            raise RuntimeError("transfer capture exceeded its request budget")
        entries.append(read_entry)
        responses.append({"method": "GET", "route": "/v4/parcel-inspector",
                          "status": read_entry["response"]["status"]})

        raw_har = {
            "log": {
                "version": "1.2",
                "creator": {"name": "profile-free-transfer-runner", "version": "1"},
                "entries": entries,
            }
        }
        har_path = output_dir / "raw-capture.har"
        har_digest = _write_new(har_path, raw_har)
        discovery = analyze_har_inputs([har_path], origin)
        discovery_digest = _write_new(output_dir / "discovery-frozen.json", discovery)
        artifact, = discovery["artifacts"]
        result = _assess(
            discovery, artifact, truth, truth_bytes, har_digest, discovery_digest,
            "capture_time_snapshot", responses, dispatched,
        )
        result_digest = _write_new(output_dir / "assessment-baseline.json", result)
        manifest = {
            "schema_version": 1,
            "experiment": "profile_free_query_transfer_v1",
            "phase": "capture_time_snapshot",
            "ground_truth_sha256": sha256(truth_bytes).hexdigest(),
            "raw_capture_sha256": har_digest,
            "discovery_snapshot_sha256": discovery_digest,
            "assessment_sha256": result_digest,
            "source_fingerprint": _hash_sources(),
            "request_budget": REQUEST_LIMIT,
            "requests_dispatched": dispatched,
        }
        _write_new(output_dir / "freeze-manifest.json", manifest)
        return result
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def _candidate_signature(candidate: dict) -> dict:
    roles = {
        item["role"]: (item["method"].upper(), item["route_template"])
        for item in candidate.get("operation_roles", [])
    }
    return {"family": candidate.get("family_hypothesis"), "roles": roles}


def _matches(candidate: dict, label: dict) -> bool:
    signature = _candidate_signature(candidate)
    if signature["family"] != label["family"]:
        return False
    expected = label["roles"]
    found = signature["roles"]
    role_map = {
        "possible_object_create": "possible_object_create",
        "possible_object_read": "possible_object_read",
    }
    return all(
        found.get(role) == (expected[role]["method"].upper(), expected[role]["route"])
        for role in role_map
    )


def _assess(discovery: dict, artifact: dict, truth: dict, truth_bytes: bytes,
            har_digest: str, discovery_digest: str, phase: str,
            responses: list[dict], dispatched: int) -> dict:
    labels = truth["relationships"]
    candidates = artifact.get("candidates", [])
    matched = []
    candidate_results = []
    for candidate in candidates:
        label_index = next((index for index, label in enumerate(labels)
                            if index not in matched and _matches(candidate, label)), None)
        if label_index is not None:
            matched.append(label_index)
        candidate_results.append({
            "candidate_id": candidate["candidate_id"],
            "result": "matched" if label_index is not None else "false_positive",
            "label_index": label_index,
            "signature": _candidate_signature(candidate),
            "status": candidate["status"],
            "validation_eligible": candidate["validation_eligible"],
        })
    observations = artifact.get("observations", [])
    seen_routes = {(item["method"].upper(), item["route_template"])
                   for item in observations}
    expected = truth["expected_operations"]
    normalized_coverage = sum(
        (item["method"].upper(), item["route"]) in seen_routes for item in expected
    )
    missed = len(labels) - len(matched)
    if normalized_coverage < len(expected):
        earliest_failure = "acquisition_or_normalization"
    elif artifact.get("interaction_links"):
        earliest_failure = None
    else:
        earliest_failure = "interaction_value_extraction"
    observations_by_id = {item["observation_id"]: item for item in observations}
    principal_relation = "unknown"
    for link in artifact.get("interaction_links", []):
        producer = observations_by_id.get(link["producer_observation_id"])
        consumer = observations_by_id.get(link["consumer_observation_id"])
        if (producer and consumer and producer.get("principal_ref")
                and consumer.get("principal_ref")):
            principal_relation = (
                "same_reference" if producer["principal_ref"] == consumer["principal_ref"]
                else "distinct_references"
            )
    return {
        "schema_version": 1,
        "experiment": "profile_free_query_transfer_v1",
        "phase": phase,
        "ground_truth_dataset_id": truth["dataset_id"],
        "ground_truth_sha256": sha256(truth_bytes).hexdigest(),
        "raw_capture_sha256": har_digest,
        "discovery_snapshot_sha256": discovery_digest,
        "profile_used": discovery.get("profile_used"),
        "model_calls": 0,
        "validation_requests_dispatched": discovery.get("validation_requests_dispatched", 0),
        "requests_dispatched": dispatched,
        "expected_operation_count": len(expected),
        "normalized_expected_operation_count": normalized_coverage,
        "candidate_count": len(candidates),
        "matched_count": len(matched),
        "false_positive_count": sum(
            item["result"] == "false_positive" for item in candidate_results
        ),
        "missed_count": missed,
        "precision": len(matched) / len(candidates) if candidates else None,
        "recall": len(matched) / len(labels) if labels else None,
        "candidate_results": candidate_results,
        "label_results": [
            {"label_index": index,
             "status": "matched" if index in matched else "missed",
             "operation_pair_normalized": all(
                 (item["method"].upper(), item["route"]) in seen_routes
                 for item in label["roles"].values()
             )}
            for index, label in enumerate(labels)
        ],
        "interaction_link_count": len(artifact.get("interaction_links", [])),
        "interaction_link_locations": [
            {"producer": item["producer_location"], "consumer": item["consumer_location"]}
            for item in artifact.get("interaction_links", [])
        ],
        "principal_context_observation_count": artifact.get("diagnostics", {}).get(
            "principal_context_observation_count", 0
        ),
        "principal_relation_for_labeled_pair": principal_relation,
        "observed_read_status": next((item["status"] for item in responses
                                       if item["route"] == "/v4/parcel-inspector"), None),
        "earliest_failure_stage": earliest_failure,
        "discovery_diagnostics": artifact.get("diagnostics", {}),
        "interpretation": (
            "A matched result is an incomplete, validation-ineligible relationship candidate. "
            "The observed cross-principal response does not establish entitlement "
            "or policy violation."
        ),
    }


def replay(raw_capture_path: Path, output_path: Path, *, phase: str = "post_improvement") -> dict:
    raw_capture_path = raw_capture_path.expanduser().resolve()
    output_path = output_path.expanduser().resolve()
    truth, truth_bytes = _read_ground_truth()
    raw_capture = json.loads(raw_capture_path.read_text(encoding="utf-8"))
    entries = raw_capture.get("log", {}).get("entries", [])
    if not entries:
        raise ValueError("frozen raw capture has no entries")
    origin = urlsplit(entries[0]["request"]["url"])
    target = f"{origin.scheme}://{origin.netloc}"
    discovery = analyze_har_inputs([raw_capture_path], target)
    artifact, = discovery["artifacts"]
    responses = [{"method": item["request"]["method"],
                  "route": urlsplit(item["request"]["url"]).path,
                  "status": item["response"]["status"]} for item in entries]
    har_digest = sha256(raw_capture_path.read_bytes()).hexdigest()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    discovery_path = output_path.with_name(output_path.stem + "-discovery.json")
    discovery_digest = _write_new(discovery_path, discovery)
    result = _assess(discovery, artifact, truth, truth_bytes, har_digest,
                     discovery_digest, phase, responses, len(entries))
    result["source_fingerprint"] = _hash_sources()
    _write_new(output_path, result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture_parser = commands.add_parser("capture")
    capture_parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    replay_parser = commands.add_parser("replay")
    replay_parser.add_argument("--raw-capture", type=Path, required=True)
    replay_parser.add_argument("--output", type=Path, required=True)
    replay_parser.add_argument("--phase", default="post_improvement")
    args = parser.parse_args(argv)
    if args.command == "capture":
        result = capture(args.output_dir)
    else:
        result = replay(args.raw_capture, args.output, phase=args.phase)
    print(json.dumps({key: result.get(key) for key in (
        "phase", "normalized_expected_operation_count", "candidate_count",
        "matched_count", "false_positive_count", "missed_count",
        "interaction_link_count", "earliest_failure_stage",
        "validation_requests_dispatched", "observed_read_status",
    )}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
