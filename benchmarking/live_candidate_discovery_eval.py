"""Evaluate passive candidate discovery on one scoped live scanner run.

The candidate snapshot is written before the application profile is opened.
This tool reports the existing passive candidate's handoff blockers and does
not construct or execute a replacement validation recipe.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config.scope import ScopeContract
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.handoff import build_handoff_manifest
from evidence.records import build_operation_inventory, observation_from_finding
from normalize.normalizer import normalize
from recon.katana_runner import run_katana


_FAMILY_ROLES = {
    "mass_assignment_to_admin": {
        "candidate": ("possible_registration", "possible_login"),
        "contract": ("register", "login", "protected"),
    },
    "multi_session_idor_read": {
        "candidate": ("possible_object_create", "possible_object_read"),
        "contract": ("register", "login", "create", "object"),
    },
}


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _write_new_json(path: Path, value: object) -> str:
    payload = _json_bytes(value)
    with path.open("xb") as stream:
        stream.write(payload)
    return sha256(payload).hexdigest()


def _route_matches(expected: str, observed: str) -> bool:
    expected_parts = expected.rstrip("/").split("/")
    observed_parts = observed.rstrip("/").split("/")
    if len(expected_parts) != len(observed_parts):
        return False
    return all(
        (part.startswith("{") and part.endswith("}") and bool(value)) or part == value
        for part, value in zip(expected_parts, observed_parts)
    )


def _validate_ground_truth(value: object) -> dict:
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("ground truth must be a schema_version 1 object")
    if value.get("family") not in _FAMILY_ROLES:
        raise ValueError("ground truth family must be one of the two live families")
    operations = value.get("expected_operations")
    relationships = value.get("relationships")
    if not isinstance(operations, list) or not operations:
        raise ValueError("ground truth needs expected_operations")
    if not isinstance(relationships, list):
        raise ValueError("ground truth needs a relationships list")
    for item in operations:
        if (not isinstance(item, dict) or not isinstance(item.get("role"), str)
                or not isinstance(item.get("method"), str)
                or not isinstance(item.get("route"), str)
                or not item["route"].startswith("/")):
            raise ValueError("ground-truth operations need role, method, and route")
        for key in ("expected_request_fields", "expected_response_fields"):
            fields = item.get(key, [])
            if not isinstance(fields, list) or any(not isinstance(field, str) for field in fields):
                raise ValueError(f"{key} must contain strings")
    role_names = set(_FAMILY_ROLES[value["family"]]["candidate"])
    for label in relationships:
        if (not isinstance(label, dict) or label.get("family") != value["family"]
                or not isinstance(label.get("roles"), dict)
                or set(label["roles"]) != role_names):
            raise ValueError("ground-truth relationship roles do not match its family")
        for operation in label["roles"].values():
            if (not isinstance(operation, dict) or not isinstance(operation.get("method"), str)
                    or not isinstance(operation.get("route"), str)
                    or not operation["route"].startswith("/")):
                raise ValueError("relationship roles need method and route")
            if not any(
                item["method"].upper() == operation["method"].upper()
                and _route_matches(operation["route"], item["route"])
                for item in operations
            ):
                raise ValueError("relationship operations must appear in expected_operations")
    return value


def _candidate_rows(snapshot: dict) -> list[dict]:
    return list(snapshot.get("analysis", {}).get("proposals", []))


def _scanner_dispatch_coverage(expected_operations: list[dict], scope_summary: dict) -> dict:
    ledger_events = scope_summary.get("request_ledger_events", [])
    dispatched = [
        event for event in scope_summary.get("request_ledger_events", [])
        if event.get("event") == "request_dispatched"
        and event.get("lifecycle") == "dispatched"
        and str(event.get("actor", "")).startswith("scanner:")
    ]
    completed = {
        event.get("request_id"): event for event in ledger_events
        if event.get("event") == "request_completed"
        and event.get("lifecycle") == "completed"
    }
    operation_results = []
    for expected in expected_operations:
        matches = []
        for event in dispatched:
            route = urlsplit(str(event.get("url_or_route") or "")).path or "/"
            if (str(event.get("method", "")).upper() == expected["method"].upper()
                    and _route_matches(expected["route"], route)):
                matches.append(event)
        operation_results.append({
            "role": expected["role"],
            "method": expected["method"].upper(),
            "route": expected["route"],
            "dispatch_count": len(matches),
            "request_ids": [item.get("request_id") for item in matches],
            "status_codes": [completed[item.get("request_id")]["status_code"]
                             for item in matches
                             if item.get("request_id") in completed
                             and isinstance(completed[item.get("request_id")].get("status_code"), int)],
        })
    covered = sum(item["dispatch_count"] > 0 for item in operation_results)
    return {
        "basis": "request_dispatched events in the scoped request ledger",
        "expected_operation_count": len(expected_operations),
        "dispatched_expected_operation_count": covered,
        "status": "complete" if covered == len(expected_operations) else "partial",
        "operations": operation_results,
    }


def _candidate_signature(candidate: dict, operations: dict[str, dict]) -> dict:
    roles = {}
    for role, operation_id in candidate.get("operation_roles", []):
        operation = operations.get(operation_id)
        if operation is None:
            continue
        roles[role] = {
            "method": operation["method"],
            "route": operation["route_template"],
        }
    return {"family": candidate.get("family"), "roles": roles}


def _label_matches(signature: dict, label: dict) -> bool:
    if signature.get("family") != label.get("family"):
        return False
    found = signature.get("roles", {})
    expected = label.get("roles", {})
    if set(found) != set(expected):
        return False
    return all(
        found[role].get("method", "").upper() == expected[role]["method"].upper()
        and _route_matches(expected[role]["route"], found[role]["route"])
        for role in expected
    )


def _label_operation_coverage(label: dict, operation_coverage: list[dict]) -> list[dict | None]:
    result = []
    for expected in label["roles"].values():
        result.append(next((item for item in operation_coverage
                            if item["method"].upper() == expected["method"].upper()
                            and _route_matches(expected["route"], item["route"])), None))
    return result


def _score_discovery(snapshot: dict, truth: dict,
                     operation_coverage: list[dict]) -> dict:
    operations = {
        item["operation_id"]: item for item in snapshot.get("inventory", {}).get("operations", [])
    }
    candidates = _candidate_rows(snapshot)
    labels = truth["relationships"]
    label_operation_coverage = [
        all(item is not None and item["normalized_evidence_complete"]
            for item in _label_operation_coverage(label, operation_coverage))
        for label in labels
    ]
    matched_labels: set[int] = set()
    candidate_results = []
    true_positive = 0
    for candidate in candidates:
        signature = _candidate_signature(candidate, operations)
        label_index = next((index for index, label in enumerate(labels)
                            if index not in matched_labels and _label_matches(signature, label)), None)
        if label_index is None:
            result = "false_positive"
        else:
            matched_labels.add(label_index)
            true_positive += 1
            result = "matched"
        candidate_results.append({
            "candidate_id": candidate["candidate_id"],
            "result": result,
            "signature": signature,
            "matched_label_index": label_index,
        })
    false_positive = len(candidates) - true_positive
    observable_labels = sum(
        available or index in matched_labels
        for index, available in enumerate(label_operation_coverage)
    )
    acquisition_limited = len(labels) - observable_labels
    rejection_reasons = {}
    rejection_matches = {index: [] for index in range(len(labels))}
    for rejection in snapshot.get("analysis", {}).get("rejections", []):
        for reason in rejection.get("reason_codes", []):
            rejection_reasons[reason] = rejection_reasons.get(reason, 0) + 1
        signature = _candidate_signature(rejection, operations)
        for index, label in enumerate(labels):
            if index not in matched_labels and _label_matches(signature, label):
                rejection_matches[index].append(rejection)
    label_results = []
    for index, label in enumerate(labels):
        available = label_operation_coverage[index]
        if index in matched_labels:
            status = "matched"
        elif not available:
            status = "acquisition_or_normalization_limited"
        elif rejection_matches[index]:
            status = "abstained"
        else:
            status = "missed"
        label_results.append({
            "label_index": index,
            "status": status,
            "rejection_reason_codes": sorted({
                reason for rejection in rejection_matches[index]
                for reason in rejection.get("reason_codes", [])
            }),
        })
    abstained = sum(item["status"] == "abstained" for item in label_results)
    missed = sum(item["status"] == "missed" for item in label_results)
    false_negative = sum(
        available and index not in matched_labels
        for index, available in enumerate(label_operation_coverage)
    )
    return {
        "ground_truth_relationship_count": len(labels),
        "observable_relationship_count": observable_labels,
        "acquisition_or_normalization_limited_relationship_count": acquisition_limited,
        "candidate_count": len(candidates),
        "matched_count": true_positive,
        "false_positive_count": false_positive,
        "abstained_relationship_count": abstained,
        "missed_count": missed,
        "unmatched_observable_relationship_count": false_negative,
        "precision": (true_positive / len(candidates)) if candidates else None,
        "recall_on_observable_relationships": (
            true_positive / observable_labels if observable_labels else None
        ),
        "end_to_end_recall": (true_positive / len(labels)) if labels else None,
        "candidate_results": candidate_results,
        "label_results": label_results,
        "rejection_count": len(snapshot.get("analysis", {}).get("rejections", [])),
        "rejection_reason_counts": dict(sorted(rejection_reasons.items())),
        "omitted_rejection_count": snapshot.get("analysis", {}).get("omitted_rejections", 0),
    }


def _profile_routes(profile: dict, family: str) -> list[dict]:
    if family == "mass_assignment_to_admin":
        return [
            {"role": "register", "method": str(profile.get("register_method") or "POST").upper(),
             "route": profile.get("register_path")},
            {"role": "login", "method": str(profile.get("login_method") or "POST").upper(),
             "route": profile.get("login_path")},
            {"role": "protected", "method": str(profile.get("protected_method") or "GET").upper(),
             "route": profile.get("protected_path")},
        ]
    workflow = profile.get("idor_workflow")
    if not isinstance(workflow, dict):
        return []
    result = [
        {"role": "register", "method": "POST", "route": workflow.get("register_path")},
        {"role": "login", "method": "POST", "route": workflow.get("login_path")},
    ]
    if workflow.get("create_mode") == "request":
        result.append({"role": "create", "method": "POST", "route": workflow.get("create_path")})
    result.append({"role": "object", "method": "GET", "route": workflow.get("object_path")})
    return result


def _inventory_has(inventory: dict, expected: dict) -> bool:
    if not isinstance(expected.get("route"), str):
        return False
    return any(
        item.get("method", "").upper() == str(expected.get("method", "")).upper()
        and _route_matches(expected["route"], item.get("route_template", ""))
        for item in inventory.get("operations", [])
    )


def _bind_candidate(candidate: dict, inventory: dict, profile_routes: list[dict], family: str) -> dict:
    operation_by_id = {
        item["operation_id"]: item for item in inventory.get("operations", [])
    }
    candidate_routes = {
        "possible_registration": "register",
        "possible_login": "login",
        "possible_object_create": "create",
        "possible_object_read": "object",
    }
    role_route_specs = {item["role"]: item for item in profile_routes}
    checks = []
    candidate_operations_match = True
    for candidate_role, operation_id in candidate.get("operation_roles", []):
        operation = operation_by_id.get(operation_id)
        profile_role = candidate_routes.get(candidate_role)
        expected = role_route_specs.get(profile_role)
        matched = bool(
            operation and expected and isinstance(expected.get("route"), str)
            and operation.get("method", "").upper() == expected.get("method", "").upper()
            and _route_matches(expected["route"], operation.get("route_template", ""))
        )
        candidate_operations_match = candidate_operations_match and matched
        checks.append({"candidate_role": candidate_role, "profile_role": profile_role,
                       "operation_id": operation_id, "route_match": matched})
    contract_routes_present = all(_inventory_has(inventory, item) for item in profile_routes)
    bound = candidate.get("family") == family and candidate_operations_match and contract_routes_present
    return {
        "candidate_id": candidate["candidate_id"],
        "family": candidate.get("family"),
        "candidate_role_checks": checks,
        "all_candidate_roles_match_profile": candidate_operations_match,
        "all_profile_contract_routes_observed": contract_routes_present,
        "profile_bound": bound,
        "binding_status": "bound" if bound else "unresolved",
        "candidate_validation_eligible": bool(candidate.get("validation_eligible")),
    }


def _earliest_stage(operation_coverage: list[dict | None], discovery_result: str,
                    binding: dict | None, handoff: dict | None) -> str | None:
    for item in operation_coverage:
        if item is None:
            return "acquisition"
        if not item["normalized_evidence_complete"]:
            return "normalization" if item["raw_mentions_required_evidence"] else "acquisition"
    if discovery_result != "matched":
        return "discovery"
    if binding is None or not binding.get("profile_bound"):
        return "profile_binding"
    if handoff is None or not handoff.get("ready_for_handoff"):
        return "validation"
    return None


def run_evaluation(target: str, ground_truth_path: Path, profile_name: str,
                   output_dir: Path) -> dict:
    """Run scanner-only acquisition and freeze profile-free discovery output."""
    parsed = urlsplit(target)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError("target must be a credential-free HTTP(S) URL without query or fragment")
    start_time_ns = time.time_ns()
    ground_truth_path = ground_truth_path.expanduser().resolve()
    if not ground_truth_path.is_file() or ground_truth_path.stat().st_mtime_ns > start_time_ns:
        raise ValueError("ground truth must exist before scanner acquisition starts")
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=False)
    run_id = str(uuid4())
    raw_path = output_dir / "katana.jsonl"
    discovery_path = output_dir / "discovery-frozen.json"
    scope = ScopeContract.for_target(target)
    scope.bind_run(run_id, target)
    acquisition_started = datetime.now(timezone.utc).isoformat()
    try:
        run_katana(target, output_path=str(raw_path), raise_errors=True, scope=scope)
        if not raw_path.is_file():
            raise RuntimeError("Katana completed without producing its raw output file")
        raw_bytes = raw_path.read_bytes()
        raw_records = []
        for line in raw_bytes.splitlines():
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                raw_records.append(value)

        findings = normalize(katana_path=str(raw_path))
        observations = []
        dropped_observation_count = 0
        for item in findings:
            observation = observation_from_finding(item)
            if observation is None:
                dropped_observation_count += 1
            else:
                observations.append(observation)
        inventory = build_operation_inventory(observations)
        readiness = assess_contract_readiness(inventory)
        analysis = analyze_offline_candidates(inventory, readiness)
        raw_document = raw_bytes.decode("utf-8", errors="replace")
        snapshot = {
            "schema_version": 1,
            "run_id": run_id,
            "target_fingerprint": scope.target_fingerprint,
            "acquisition_started_at": acquisition_started,
            "scanner": "katana",
            "scanner_raw_sha256": sha256(raw_bytes).hexdigest(),
            "scanner_raw_byte_count": len(raw_bytes),
            "scanner_raw_record_count": len(raw_records),
            "normalized_finding_count": len(findings),
            "observation_count": len(observations),
            "dropped_observation_count": dropped_observation_count,
            "unresolved_observation_ids": list(inventory.unresolved_observation_ids),
            "observations": [asdict(item) for item in observations],
            "inventory": {
                "operations": [asdict(item) for item in inventory.operations],
            },
            "analysis": {
                "proposals": [asdict(item) for item in analysis.proposals],
                "rejections": [asdict(item) for item in analysis.rejections],
                "omitted_rejections": analysis.omitted_rejections,
            },
        }
        discovery_sha256 = _write_new_json(discovery_path, snapshot)

        # Read and score labels only after the discovery artifact is frozen.
        truth_bytes = ground_truth_path.read_bytes()
        truth = _validate_ground_truth(json.loads(truth_bytes))
        normalized_operations = snapshot["inventory"]["operations"]
        operation_coverage = []
        for expected in truth["expected_operations"]:
            raw_route_mention = expected["route"] in raw_document
            matching_operations = [item for item in normalized_operations if
                item.get("method", "").upper() == expected["method"].upper()
                and _route_matches(expected["route"], item.get("route_template", ""))
            ]
            matching_observations = [
                {"observation_id": item["observation_id"], "source": item["source"],
                 "observation_mode": item["observation_mode"],
                 "verification_state": item["verification_state"],
                 "request_fields": list(item["request_fields"]),
                 "response_fields": list(item["response_fields"]),
                 "field_semantics": [list(pair) for pair in item["field_semantics"]]}
                for item in snapshot["observations"]
                if item.get("method", "").upper() == expected["method"].upper()
                and _route_matches(expected["route"], item.get("route_template") or item.get("observed_route", ""))
            ]
            normalized_request_fields = sorted({
                support["name"]
                for item in matching_operations
                for support in item.get("request_field_support", [])
                if isinstance(support, dict) and isinstance(support.get("name"), str)
            })
            normalized_response_fields = sorted({
                field for observation in matching_observations
                for field in observation.get("response_fields", [])
            })
            expected_request_fields = expected.get("expected_request_fields", [])
            expected_response_fields = expected.get("expected_response_fields", [])
            missing_request_fields = sorted(set(expected_request_fields) - set(normalized_request_fields))
            missing_response_fields = sorted(set(expected_response_fields) - set(normalized_response_fields))
            raw_missing_field_mentions = sorted(
                field for field in set(missing_request_fields + missing_response_fields)
                if field in raw_document
            )
            required_evidence_complete = bool(matching_operations) and not missing_request_fields and not missing_response_fields
            operation_coverage.append({
                **expected,
                "raw_route_mention": raw_route_mention,
                "normalized_operation_present": bool(matching_operations),
                "normalized_request_fields": normalized_request_fields,
                "normalized_response_fields": normalized_response_fields,
                "missing_expected_request_fields": missing_request_fields,
                "missing_expected_response_fields": missing_response_fields,
                "raw_missing_field_mentions": raw_missing_field_mentions,
                "raw_mentions_required_evidence": raw_route_mention or bool(raw_missing_field_mentions),
                "normalized_evidence_complete": required_evidence_complete,
                "normalization_lost_evidence": (raw_route_mention or bool(raw_missing_field_mentions))
                and not required_evidence_complete,
                "normalized_observations": matching_observations,
            })
        discovery_score = _score_discovery(snapshot, truth, operation_coverage)

        # Profile import is deliberately delayed until after discovery output and scoring.
        from config.profiles import get_profile

        profile_load_started_at = datetime.now(timezone.utc).isoformat()
        profile = get_profile(profile_name)
        profile_routes = _profile_routes(profile, truth["family"])
        profile_readiness = assess_contract_readiness(
            inventory, profile, origin=next(iter(scope.allowed_origins)),
        )
        profile_readiness_rows = [
            {"family": item.family,
             "prerequisites": [asdict(prerequisite) for prerequisite in item.prerequisites]}
            for item in profile_readiness.contracts
        ]
        bindings = [_bind_candidate(candidate, snapshot["inventory"], profile_routes,
                                    truth["family"])
                    for candidate in _candidate_rows(snapshot)]
        manifests = {
            candidate.candidate_id: build_handoff_manifest(candidate, inventory)
            for candidate in analysis.proposals
        }
        binding_by_id = {item["candidate_id"]: item for item in bindings}
        candidate_results = []
        for result in discovery_score["candidate_results"]:
            manifest = manifests.get(result["candidate_id"])
            handoff = asdict(manifest) if manifest is not None else None
            binding = binding_by_id.get(result["candidate_id"])
            label_coverage = (
                _label_operation_coverage(truth["relationships"][result["matched_label_index"]],
                                          operation_coverage)
                if result["matched_label_index"] is not None else []
            )
            candidate_results.append({
                **result,
                "profile_binding": binding,
                "validation": {
                    "status": ("skipped_candidate_ineligible" if handoff and not handoff["ready_for_handoff"]
                               else "not_run"),
                    "requests_dispatched": 0,
                    "handoff_manifest": handoff,
                },
                "earliest_failure_stage": _earliest_stage(
                    label_coverage, result["result"], binding, handoff,
                ),
            })
        labels = []
        for scored_label in discovery_score["label_results"]:
            label_index = scored_label["label_index"]
            label = truth["relationships"][label_index]
            matched = next((item for item in candidate_results
                            if item["result"] == "matched"
                            and item["matched_label_index"] == label_index), None)
            binding = (binding_by_id.get(matched["candidate_id"]) if matched else None)
            handoff = (asdict(manifests[matched["candidate_id"]]) if matched else None)
            label_coverage = _label_operation_coverage(label, operation_coverage)
            labels.append({
                "label_index": label_index,
                "discovery_result": scored_label["status"],
                "rejection_reason_codes": scored_label["rejection_reason_codes"],
                "candidate_id": matched["candidate_id"] if matched else None,
                "earliest_failure_stage": _earliest_stage(
                    label_coverage,
                    "matched" if matched else scored_label["status"], binding, handoff,
                ),
            })

        scope_summary = scope.summary()
        route_mentions = sum(item["raw_route_mention"] for item in operation_coverage)
        assessment = {
            "schema_version": 1,
            "run_id": run_id,
            "target_fingerprint": scope.target_fingerprint,
            "family": truth["family"],
            "ground_truth_dataset_id": truth.get("dataset_id"),
            "ground_truth_sha256": sha256(truth_bytes).hexdigest(),
            "ground_truth_preexisted_run": True,
            "profile_name": profile_name,
            "profile_load_started_at": profile_load_started_at,
            "discovery_artifact": {
                "path": discovery_path.name,
                "sha256": discovery_sha256,
                "immutable_before_profile_load": True,
            },
            "raw_scanner_artifact": {
                "path": raw_path.name,
                "sha256": snapshot["scanner_raw_sha256"],
                "record_count": snapshot["scanner_raw_record_count"],
            },
            "acquisition": {
                "raw_route_mention_status": ("complete" if route_mentions == len(operation_coverage)
                                              else "partial"),
                "expected_operation_count": len(operation_coverage),
                "raw_route_mentions": route_mentions,
                "scanner_dispatch_coverage": _scanner_dispatch_coverage(
                    truth["expected_operations"], scope_summary,
                ),
                "claim_limit": "Route mentions and form metadata in raw crawler responses are passive scanner evidence. A request_dispatched ledger event is required to claim the scanner issued that method-specific operation.",
            },
            "normalization": {
                "status": "complete" if all(item["normalized_evidence_complete"]
                                                for item in operation_coverage) else "partial",
                "operation_coverage": operation_coverage,
                "normalized_finding_count": len(findings),
                "observation_count": len(observations),
                "dropped_observation_count": dropped_observation_count,
                "unresolved_observation_ids": list(inventory.unresolved_observation_ids),
            },
            "discovery": {**discovery_score, "candidate_results": candidate_results,
                          "label_results": labels},
            "profile_binding": {
                "status": ("no_candidates" if not bindings else
                           "complete" if all(item["profile_bound"] for item in bindings) else "partial"),
                "expected_profile_routes": profile_routes,
                "contract_readiness": profile_readiness_rows,
                "candidate_bindings": bindings,
            },
            "validation": {
                "status": ("not_run_no_candidates" if not analysis.proposals
                           else "not_run_ineligible_passive_candidates"),
                "reason": "Every passive proposal is validation-ineligible until a reviewed recipe, scope review, intent review, and per-step approval exist.",
                "requests_dispatched_after_discovery": 0,
            },
            "scope_summary": scope_summary,
        }
        assessment_path = output_dir / "assessment.json"
        _write_new_json(assessment_path, assessment)
        return assessment
    finally:
        scope.close_scanner_proxies()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--ground-truth", required=True, type=Path)
    parser.add_argument("--profile", required=True,
                        help="Profile path or built-in name, opened only after discovery freeze")
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    result = run_evaluation(args.target, args.ground_truth, args.profile, args.output_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
