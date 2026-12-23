"""Capture a bounded owner-to-actor workflow on the local Phase 12 fixture."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import secrets
import sys
import time
from threading import Thread
from urllib.parse import urlsplit
from uuid import uuid4
import argparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config.scope import ScopeContract, scoped_session  # noqa: E402
from evidence.candidates import analyze_offline_candidates  # noqa: E402
from evidence.diagnostics import assess_contract_readiness  # noqa: E402
from evidence.records import (  # noqa: E402
    EvidenceObservation,
    build_operation_inventory,
)
from evidence.relationships import (  # noqa: E402
    ResourceRelationshipClaim,
    build_resource_relationship_model,
)
from fixtures.phase12.tenant_membership_idor import TenantMembershipIdorServer  # noqa: E402
from benchmarking.live_candidate_discovery_eval import (  # noqa: E402
    _route_matches,
    _score_discovery,
    _validate_ground_truth,
)


GROUND_TRUTH_PATH = (
    ROOT
    / "data/live_candidate_discovery_v3/tenant-membership-interaction-ground-truth-v1.json"
)
SCANNER_BASELINE_PATH = (
    ROOT
    / "data/live_candidate_discovery_v2/runs"
    / "tenant-membership-live-01/discovery-frozen.json"
)
DEFAULT_OUTPUT_DIR = (
    ROOT / "data/live_candidate_discovery_v3/runs" / "tenant-membership-live-02"
)
REQUEST_BUDGET = 6
REQUEST_RATE = 10


def _json_bytes(value: object) -> bytes:
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode()


def _write_new_json(path: Path, value: object) -> str:
    data = _json_bytes(value)
    with path.open("xb") as stream:
        stream.write(data)
    return sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _opaque_ref(prefix: str, raw_value: str, salt: bytes) -> str:
    digest = hmac.new(salt, raw_value.encode("utf-8"), sha256).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _json_paths(value: object, prefix: str = "") -> list[str]:
    paths = []
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(child, dict) and child:
                paths.extend(_json_paths(child, path))
            elif isinstance(child, list) and child:
                for index, item in enumerate(child):
                    if isinstance(item, (dict, list)):
                        paths.extend(_json_paths(item, f"{path}[{index}]"))
                    else:
                        paths.append(f"{path}[{index}]")
            else:
                paths.append(path)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            paths.extend(_json_paths(item, f"{prefix}[{index}]"))
    return sorted(set(paths))


def _redacted_route(path: str) -> str:
    prefix = "/vault/records/"
    return "/vault/records/{record_key}" if path.startswith(prefix) else path


def _validate_loopback_target(base_url: str) -> None:
    parsed = urlsplit(base_url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.username
        or parsed.password
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "interaction capture is restricted to the local loopback fixture"
        )


def _operation_ids(inventory) -> dict[tuple[str, str], str]:
    return {
        (item.method, item.route_template): item.operation_id
        for item in inventory.operations
    }


def _captured_dependencies(events: list[dict], inventory) -> list[dict]:
    event_by_id = {item["event_id"]: item for item in events}
    observation_by_source = {
        item.source_reference: item for item in inventory.observations
    }
    operation_by_observation = {
        observation_id: operation
        for operation in inventory.operations
        for observation_id in operation.observation_ids
    }
    owner_register = event_by_id["TX-001"]
    actor_register = event_by_id["TX-002"]
    owner_login = event_by_id["TX-003"]
    actor_login = event_by_id["TX-004"]
    owner_create = event_by_id["TX-005"]
    actor_read = event_by_id["TX-006"]
    pairs = [
        (
            "DC-LIVE-OWNER-HANDLE",
            owner_register,
            owner_login,
            "request:handle",
            "request:handle",
            "request_field_value_reuse",
            owner_register["handle_ref"],
            "Owner handle was submitted at registration and successful session creation.",
        ),
        (
            "DC-LIVE-OWNER-PASSPHRASE",
            owner_register,
            owner_login,
            "request:passphrase",
            "request:passphrase",
            "request_field_value_reuse",
            owner_register["passphrase_ref"],
            "Owner passphrase was submitted at registration and successful session creation.",
        ),
        (
            "DC-LIVE-ACTOR-HANDLE",
            actor_register,
            actor_login,
            "request:handle",
            "request:handle",
            "request_field_value_reuse",
            actor_register["handle_ref"],
            "Actor handle was submitted at registration and successful session creation.",
        ),
        (
            "DC-LIVE-ACTOR-PASSPHRASE",
            actor_register,
            actor_login,
            "request:passphrase",
            "request:passphrase",
            "request_field_value_reuse",
            actor_register["passphrase_ref"],
            "Actor passphrase was submitted at registration and successful session creation.",
        ),
        (
            "DC-LIVE-OWNER-SESSION-CREATE",
            owner_login,
            owner_create,
            "response:session.credentials.token",
            "request:header.Authorization",
            "session_token_to_authorization_header",
            owner_login["session_ref"],
            "The owner session returned by authentication was used for record creation.",
        ),
        (
            "DC-LIVE-ACTOR-SESSION-READ",
            actor_login,
            actor_read,
            "response:session.credentials.token",
            "request:header.Authorization",
            "session_token_to_authorization_header",
            actor_login["session_ref"],
            "The distinct actor session returned by authentication was used for the protected read.",
        ),
        (
            "DC-LIVE-RESOURCE-REFERENCE",
            owner_create,
            actor_read,
            "response:record.key",
            "request:path_segment[3]",
            "response_value_to_path_segment",
            owner_create["resource_ref"],
            "The record key returned by owner creation was consumed as the actor read path segment. The read returned the same record with status 200.",
        ),
    ]
    dependencies = []
    for (
        dependency_id,
        producer_event,
        consumer_event,
        producer_location,
        consumer_location,
        correlation_kind,
        value_ref,
        interpretation,
    ) in pairs:
        producer_observation = observation_by_source[producer_event["event_id"]]
        consumer_observation = observation_by_source[consumer_event["event_id"]]
        producer_operation = operation_by_observation[
            producer_observation.observation_id
        ]
        consumer_operation = operation_by_observation[
            consumer_observation.observation_id
        ]
        dependencies.append(
            {
                "dependency_id": dependency_id,
                "producer_operation_id": producer_operation.operation_id,
                "consumer_operation_id": consumer_operation.operation_id,
                "producer_observation_id": producer_observation.observation_id,
                "consumer_observation_id": consumer_observation.observation_id,
                "producer_location": producer_location,
                "consumer_location": consumer_location,
                "correlation_kind": correlation_kind,
                "interpretation": interpretation,
                "resource_identity_status": "observed_same_resource"
                if dependency_id == "DC-LIVE-RESOURCE-REFERENCE"
                else "not_assessed",
                "temporal_basis": "recorded_event_timestamps",
                "capture_order_relation": "producer_before_consumer",
                "timing_source": "scoped_python_request_start_and_completion",
                "value_ref": value_ref,
                "producer_completed_at": producer_event["completed_at"],
                "consumer_started_at": consumer_event["started_at"],
            }
        )
    return dependencies


def run_capture(
    output_dir: Path = DEFAULT_OUTPUT_DIR, ground_truth_path: Path = GROUND_TRUTH_PATH
) -> dict:
    ground_truth_path = ground_truth_path.expanduser().resolve()
    if (
        not ground_truth_path.is_file()
        or ground_truth_path.stat().st_mtime_ns > time.time_ns()
    ):
        raise ValueError(
            "pre-capture ground truth must exist before any interaction request"
        )
    ground_truth_bytes = ground_truth_path.read_bytes()
    ground_truth = _validate_ground_truth(json.loads(ground_truth_bytes))
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=False)
    run_id = str(uuid4())
    value_salt = secrets.token_bytes(32)
    server = TenantMembershipIdorServer(
        ("127.0.0.1", 0),
        enforce_workspace_membership=False,
    )
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    _validate_loopback_target(base_url)
    scope = ScopeContract.for_target(base_url)
    scope.bind_run(run_id, base_url)
    scope.max_total_http_requests = REQUEST_BUDGET
    scope.max_python_http_requests = REQUEST_BUDGET
    scope.requests_per_second = REQUEST_RATE
    scope.python_requests_per_second = REQUEST_RATE
    scope.validation_request_reserve = 0
    scope.max_run_seconds = 30
    scope.max_response_bytes = 16 * 1024
    scope.max_total_response_bytes = 96 * 1024
    session = scoped_session(scope, "python:phase12_interaction_capture")
    session.trust_env = False
    events = []

    def send(
        event_id: str,
        actor: str,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        headers: dict | None = None,
        route_template: str | None = None,
        principal_ref: str | None = None,
        session_ref: str | None = None,
    ) -> tuple[dict, dict]:
        started_at = _now()
        response = session.request(
            method,
            base_url + path,
            json=body,
            headers=headers or {},
            allow_redirects=False,
            timeout=(2, 3),
        )
        completed_at = _now()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError(f"{event_id} response was not a JSON object")
        template = route_template or path
        event = {
            "event_id": event_id,
            "actor_role": actor,
            "method": method.upper(),
            "route_template": template,
            "status_code": response.status_code,
            "request_fields": sorted(body) if body else [],
            "header_names": sorted(headers) if headers else [],
            "response_fields": _json_paths(payload),
            "started_at": started_at,
            "completed_at": completed_at,
            "principal_ref": principal_ref,
            "session_ref": session_ref,
            "response_bytes": len(response.content),
        }
        events.append(event)
        return event, payload

    try:
        owner_handle = "phase12-owner-" + secrets.token_hex(6)
        owner_passphrase = secrets.token_urlsafe(18)
        actor_handle = "phase12-actor-" + secrets.token_hex(6)
        actor_passphrase = secrets.token_urlsafe(18)
        caption = "phase12-record-" + secrets.token_hex(6)

        owner_register, owner_registration = send(
            "TX-001",
            "owner",
            "POST",
            "/members",
            body={"handle": owner_handle, "passphrase": owner_passphrase},
        )
        owner_principal = owner_registration["member"]["key"]
        owner_ref = _opaque_ref("P", owner_principal, value_salt)
        owner_register["principal_ref"] = owner_ref
        owner_register["handle_ref"] = _opaque_ref("V", owner_handle, value_salt)
        owner_register["passphrase_ref"] = _opaque_ref(
            "V", owner_passphrase, value_salt
        )

        actor_register, actor_registration = send(
            "TX-002",
            "actor",
            "POST",
            "/members",
            body={"handle": actor_handle, "passphrase": actor_passphrase},
        )
        actor_principal = actor_registration["member"]["key"]
        actor_ref = _opaque_ref("P", actor_principal, value_salt)
        actor_register["principal_ref"] = actor_ref
        actor_register["handle_ref"] = _opaque_ref("V", actor_handle, value_salt)
        actor_register["passphrase_ref"] = _opaque_ref(
            "V", actor_passphrase, value_salt
        )

        owner_login, owner_login_payload = send(
            "TX-003",
            "owner",
            "POST",
            "/auth/tokens",
            body={"handle": owner_handle, "passphrase": owner_passphrase},
            principal_ref=owner_ref,
        )
        owner_token = owner_login_payload["session"]["credentials"]["token"]
        owner_subject = owner_login_payload["session"]["subject"]["key"]
        owner_session_ref = _opaque_ref("S", owner_token, value_salt)
        owner_login["session_ref"] = owner_session_ref

        actor_login, actor_login_payload = send(
            "TX-004",
            "actor",
            "POST",
            "/auth/tokens",
            body={"handle": actor_handle, "passphrase": actor_passphrase},
            principal_ref=actor_ref,
        )
        actor_token = actor_login_payload["session"]["credentials"]["token"]
        actor_subject = actor_login_payload["session"]["subject"]["key"]
        actor_session_ref = _opaque_ref("S", actor_token, value_salt)
        actor_login["session_ref"] = actor_session_ref

        if (
            owner_subject != owner_principal
            or actor_subject != actor_principal
            or owner_subject == actor_subject
        ):
            raise ValueError(
                "registration and authenticated principal identities did not match the expected distinct users"
            )

        owner_create, created_payload = send(
            "TX-005",
            "owner",
            "POST",
            "/workspaces/records",
            body={"caption": caption},
            headers={"Authorization": "Session " + owner_token},
            principal_ref=owner_ref,
            session_ref=owner_session_ref,
        )
        created_record = created_payload["record"]
        resource_key = created_record["key"]
        owner_create["resource_ref"] = _opaque_ref("R", resource_key, value_salt)

        actor_read, read_payload = send(
            "TX-006",
            "actor",
            "GET",
            "/vault/records/" + resource_key,
            headers={"Authorization": "Session " + actor_token},
            route_template="/vault/records/{record_key}",
            principal_ref=actor_ref,
            session_ref=actor_session_ref,
        )
        read_record = read_payload["record"]
        actor_read["resource_ref"] = _opaque_ref("R", read_record["key"], value_salt)

        effect_checks = {
            "owner_actor_principal_refs_distinct": owner_ref != actor_ref,
            "owner_registration_matches_owner_session": owner_principal
            == owner_subject,
            "actor_registration_matches_actor_session": actor_principal
            == actor_subject,
            "created_record_owner_matches_owner": created_record["audit"]["createdBy"][
                "subject"
            ]
            == owner_principal,
            "actor_read_returned_created_record": read_record["key"] == resource_key,
            "actor_read_returned_owner_identity": read_record["audit"]["createdBy"][
                "subject"
            ]
            == owner_principal,
            "actor_read_status_200": actor_read["status_code"] == 200,
        }
        if not all(effect_checks.values()):
            raise ValueError(
                "captured workflow did not satisfy every predeclared effect check"
            )

        observations = []
        for event in events:
            observations.append(
                EvidenceObservation(
                    observation_id="EO-"
                    + sha256(
                        f"{run_id}:{event['event_id']}:{event['method']}:{event['route_template']}".encode()
                    ).hexdigest()[:16],
                    source="python_interaction_capture",
                    source_reference=event["event_id"],
                    observation_mode="recorded_transaction",
                    verification_state="recorded",
                    evidence_kinds=tuple(
                        [
                            "route",
                            "method",
                            "response_status",
                            "request_fields",
                            "response_fields",
                        ]
                        + (["request_header_names"] if event["header_names"] else [])
                    ),
                    origin="https://application.invalid",
                    observed_route=event["route_template"],
                    route_template=event["route_template"],
                    route_template_issue=None,
                    method=event["method"],
                    request_fields=tuple(event["request_fields"]),
                    response_fields=tuple(event["response_fields"]),
                    request_media_type="application/json"
                    if event["request_fields"]
                    else None,
                    response_media_type="application/json",
                    response_status=event["status_code"],
                    principal_ref=event.get("principal_ref"),
                    session_ref=event.get("session_ref"),
                )
            )
        inventory = build_operation_inventory(observations)
        create_observation_id = next(
            item.observation_id
            for item in observations
            if item.source_reference == "TX-005"
        )
        read_observation_id = next(
            item.observation_id
            for item in observations
            if item.source_reference == "TX-006"
        )
        resource_claim = ResourceRelationshipClaim(
            left_observation_id=create_observation_id,
            right_observation_id=read_observation_id,
            left_resource_ref=owner_create["resource_ref"],
            right_resource_ref=actor_read["resource_ref"],
            comparison="same_resource",
            basis="observed",
        )
        relationships = build_resource_relationship_model(inventory, [resource_claim])
        readiness = assess_contract_readiness(inventory)
        analysis = analyze_offline_candidates(inventory, readiness, relationships)
        dependencies = _captured_dependencies(events, inventory)
        snapshot = {
            "schema_version": 1,
            "run_id": run_id,
            "target_fingerprint": scope.target_fingerprint,
            "acquisition_started_at": events[0]["started_at"],
            "acquisition_source": "bounded_python_interactions_on_local_fixture",
            "interaction_request_budget": REQUEST_BUDGET,
            "interaction_requests_used": len(events),
            "observations": [asdict(item) for item in observations],
            "inventory": {
                "operations": [asdict(item) for item in inventory.operations]
            },
            "resource_relationships": asdict(relationships),
            "captured_dependencies": dependencies,
            "effect_checks": effect_checks,
            "analysis": {
                "proposals": [asdict(item) for item in analysis.proposals],
                "rejections": [asdict(item) for item in analysis.rejections],
                "omitted_rejections": analysis.omitted_rejections,
            },
        }
        discovery_path = output_dir / "discovery-frozen.json"
        discovery_sha256 = _write_new_json(discovery_path, snapshot)

        raw_scope_summary = scope.summary()
        sanitized_ledger = []
        for item in raw_scope_summary["request_ledger_events"]:
            parsed_url = urlsplit(item["url_or_route"])
            route = _redacted_route(parsed_url.path or "/")
            sanitized_ledger.append(
                {
                    "run_id": item["run_id"],
                    "request_id": item["request_id"],
                    "event": item["event"],
                    "lifecycle": item.get("lifecycle"),
                    "actor": item["actor"],
                    "component": item["component"],
                    "method": item["method"],
                    "url_or_route": "https://application.invalid" + route,
                    "outcome": item["outcome"],
                    "counts_toward_budget": item["counts_toward_budget"],
                    "bytes_in": item["bytes_in"],
                    "bytes_out": item["bytes_out"],
                    "status_code": item.get("status_code"),
                    "ts": item["ts"],
                }
            )

        operation_coverage = []
        for expected in ground_truth["expected_operations"]:
            matches = [
                operation
                for operation in inventory.operations
                if operation.method == expected["method"].upper()
                and _route_matches(expected["route"], operation.route_template)
            ]
            request_names = sorted(
                {
                    field.name
                    for operation in matches
                    for field in operation.request_field_support
                }
            )
            response_names = sorted(
                {
                    field.name
                    for operation in matches
                    for field in operation.response_field_support
                }
            )
            missing_request = sorted(
                set(expected.get("expected_request_fields", [])) - set(request_names)
            )
            missing_response = sorted(
                set(expected.get("expected_response_fields", [])) - set(response_names)
            )
            operation_coverage.append(
                {
                    **expected,
                    "raw_route_mention": bool(matches),
                    "normalized_operation_present": bool(matches),
                    "normalized_request_fields": request_names,
                    "normalized_response_fields": response_names,
                    "missing_expected_request_fields": missing_request,
                    "missing_expected_response_fields": missing_response,
                    "raw_missing_field_mentions": [],
                    "raw_mentions_required_evidence": bool(matches),
                    "normalized_evidence_complete": bool(matches)
                    and not missing_request
                    and not missing_response,
                    "normalization_lost_evidence": False,
                    "normalized_observations": [],
                    "evidence_source": "python_interaction_capture",
                }
            )
        discovery_score = _score_discovery(snapshot, ground_truth, operation_coverage)

        scanner_baseline = json.loads(SCANNER_BASELINE_PATH.read_text(encoding="utf-8"))
        scanner_routes = sorted(
            {
                (item["method"], item["route_template"])
                for item in scanner_baseline["inventory"]["operations"]
            }
        )
        interactions = {
            "schema_version": 1,
            "run_id": run_id,
            "ground_truth_dataset_id": ground_truth.get("dataset_id"),
            "ground_truth_sha256": sha256(ground_truth_bytes).hexdigest(),
            "ground_truth_preexisted_capture": True,
            "discovery_artifact": {
                "path": discovery_path.name,
                "sha256": discovery_sha256,
                "immutable_before_scoring": True,
            },
            "interaction_plan": [
                "register owner",
                "register actor",
                "authenticate owner",
                "authenticate actor",
                "create as owner",
                "read same resource as actor",
            ],
            "events": [
                {
                    key: value
                    for key, value in event.items()
                    if key not in {"handle_ref", "passphrase_ref", "resource_ref"}
                }
                for event in events
            ],
            "dependencies": dependencies,
            "effect_checks": effect_checks,
            "scanner_capture_comparison": {
                "baseline_path": str(SCANNER_BASELINE_PATH.relative_to(ROOT)),
                "baseline_run_id": scanner_baseline["run_id"],
                "scanner_operations_remain_separate": scanner_routes,
                "interaction_observations_added_to_scanner_inventory": False,
            },
            "request_ledger": {
                "status": raw_scope_summary["request_ledger_status"],
                "total_http_requests": raw_scope_summary["total_http_requests"],
                "request_budget": raw_scope_summary["total_http_request_budget"],
                "dispatched_count": sum(
                    item["event"] == "request_dispatched" for item in sanitized_ledger
                ),
                "completed_count": sum(
                    item["event"] == "request_completed" for item in sanitized_ledger
                ),
                "events": sanitized_ledger,
            },
            "privacy": {
                "raw_credentials_tokens_object_ids_and_caption_persisted": False,
                "value_references": "run-local HMAC identifiers; HMAC key discarded",
                "response_bodies_persisted": False,
                "target_origin_persisted": False,
            },
            "deterministic_discovery": discovery_score,
            "profile_loaded": False,
            "candidate_logic_changed": False,
            "validation_after_capture": False,
        }
        capture_sha256 = _write_new_json(
            output_dir / "interaction-capture.json", interactions
        )
        assessment = {
            "schema_version": 1,
            "run_id": run_id,
            "capture_artifact": {
                "path": "interaction-capture.json",
                "sha256": capture_sha256,
            },
            "discovery_artifact": {
                "path": discovery_path.name,
                "sha256": discovery_sha256,
            },
            "earliest_failure_stage": (
                "discovery"
                if discovery_score["matched_count"] == 0
                and discovery_score["observable_relationship_count"] > 0
                else None
            ),
            "discovery": discovery_score,
            "request_budget": {
                "limit": REQUEST_BUDGET,
                "used": raw_scope_summary["total_http_requests"],
                "ledger_status": raw_scope_summary["request_ledger_status"],
            },
            "profile_loaded": False,
            "validation_requests_dispatched": 0,
        }
        assessment_sha256 = _write_new_json(output_dir / "assessment.json", assessment)
        return {**assessment, "assessment_sha256": assessment_sha256}
    finally:
        session.close()
        scope.close_scanner_proxies()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--ground-truth", type=Path, default=GROUND_TRUTH_PATH)
    arguments = parser.parse_args()
    result = run_capture(arguments.output_dir, arguments.ground_truth)
    print(json.dumps(result, indent=2, sort_keys=True))
