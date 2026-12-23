"""Measure explicit share-grant evidence in the ordinary passive HAR path."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import secrets
import tempfile
from threading import Thread

from benchmarking.authorization_boundary_eval_v1 import (
    CASE_ACTORS,
    ROOT,
    _candidate_summary,
    _send_local_request,
)
from fixtures.phase12.resource_share_grant_acl import ResourceShareGrantServer
from web_chain_cli.passive_har_discovery import analyze_har_inputs


GROUND_TRUTH_PATH = ROOT / "data/authorization_boundary_eval_v1/grant-ground-truth.json"
FIXTURE_PATH = ROOT / "fixtures/phase12/resource_share_grant_acl.py"
DEFAULT_OUTPUT_PATH = ROOT / "data/authorization_boundary_eval_v1/grant-results.json"
REQUEST_LIMIT = 12


def run_evaluation(
    output_path: Path | None = None, *, mode: str = "enforced",
) -> dict:
    if mode not in {"enforced", "unscoped_vulnerable"}:
        raise ValueError("mode must be enforced or unscoped_vulnerable")
    ground_truth_bytes = GROUND_TRUTH_PATH.read_bytes()
    ground_truth = json.loads(ground_truth_bytes)
    cases = ground_truth.get("cases")
    if (ground_truth.get("schema_version") != 1
            or ground_truth.get("fixture") != "resource_share_grant_acl_v1"
            or not isinstance(cases, list)
            or {item.get("case_id") for item in cases} != set(CASE_ACTORS)):
        raise ValueError("unsupported grant-workflow ground truth")

    server = ResourceShareGrantServer(
        ("127.0.0.1", 0), enforce_share_grants=mode == "enforced",
    )
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    setup_entries: list[dict] = []
    requests_used = 0

    def bounded_request(*args, **kwargs):
        nonlocal requests_used
        requests_used += 1
        if requests_used > REQUEST_LIMIT:
            raise RuntimeError("grant evaluation request budget exceeded")
        return _send_local_request(origin, *args, **kwargs)

    try:
        accounts = {
            name: {
                "handle": f"{name}-{secrets.token_hex(5)}",
                "passphrase": secrets.token_urlsafe(18),
            }
            for name in ("creator", "shared_member", "unshared_account")
        }
        account_ids = {}
        for name, account in accounts.items():
            status, response, entry = bounded_request("POST", "/accounts", body=account)
            if status != 201:
                raise RuntimeError("grant fixture account setup failed")
            account_ids[name] = response["account"]["id"]
            setup_entries.append(entry)

        tokens = {}
        for name, account in accounts.items():
            status, response, entry = bounded_request("POST", "/sessions", body=account)
            if status != 200:
                raise RuntimeError("grant fixture session setup failed")
            tokens[name] = response["session"]["access_token"]
            setup_entries.append(entry)

        status, created, create_entry = bounded_request(
            "POST",
            "/api/documents",
            body={"title": "explicit-grant-evaluation-document"},
            token=tokens["creator"],
        )
        if status != 201:
            raise RuntimeError("grant fixture document creation failed")
        document_id = created["document"]["id"]
        setup_entries.append(create_entry)

        grant_body = {
            "document_id": document_id,
            "account_id": account_ids["shared_member"],
            "permission": "read",
        }
        grant_status, grant_response, grant_entry = bounded_request(
            "POST", "/api/shares", body=grant_body, token=tokens["creator"],
        )
        if grant_status != 201 or grant_response.get("share", {}).get("state") != "active":
            raise RuntimeError("explicit document share was not accepted")
        setup_entries.append(grant_entry)

        with tempfile.TemporaryDirectory(prefix="authorization-grant-eval-") as temp:
            temp_root = Path(temp)
            evaluated_cases = []
            for ground_case in cases:
                actor = CASE_ACTORS[ground_case["case_id"]]
                token = tokens.get(actor) if actor is not None else None
                read_status, _read_response, read_entry = bounded_request(
                    "GET", f"/api/documents/{document_id}", token=token,
                )
                entries = [*setup_entries, read_entry]
                har_path = temp_root / f"{ground_case['case_id']}.har"
                har_path.write_text(
                    json.dumps({"log": {"version": "1.2", "entries": entries}}),
                    encoding="utf-8",
                )
                report = analyze_har_inputs([har_path], origin)
                artifact, = report["artifacts"]
                share_observation = next(
                    item for item in artifact["observations"]
                    if item["method"] == "POST"
                    and item["route_template"] == "/api/shares"
                )
                create_observation = next(
                    item for item in artifact["observations"]
                    if item["method"] == "POST"
                    and item["route_template"] == "/api/documents"
                )
                read_observation = next(
                    item for item in artifact["observations"]
                    if item["source_reference"] == f"HAR-{len(entries) - 1:04d}"
                )
                candidates = _candidate_summary(artifact)
                typed_grant_evidence = artifact.get("authorization_grant_inferences", [])
                grant_inference = next(
                    (
                        item for item in typed_grant_evidence
                        if item["grant_observation_id"]
                        == share_observation["observation_id"]
                        and item["read_observation_id"]
                        == read_observation["observation_id"]
                    ),
                    None,
                )
                expected_status = ground_case["expected_status_by_mode"][mode]
                evaluated_cases.append({
                    "case_id": ground_case["case_id"],
                    "context": ground_case["context"],
                    "expected_entitlement": ground_case["expected_entitlement"],
                    "expected_status": expected_status,
                    "policy_expected_status": ground_case["expected_status_by_mode"]["enforced"],
                    "observed_status": read_status,
                    "status_match": read_status == expected_status,
                    "grant_evidence": {
                        "grant_hypothesis_id": (
                            grant_inference["hypothesis_id"] if grant_inference else None
                        ),
                        "grant_observation_id": (
                            grant_inference["grant_observation_id"]
                            if grant_inference else None
                        ),
                        "share_operation_observed": any(
                            item["method"] == "POST"
                            and item["route_template"] == "/api/shares"
                            for item in artifact["observations"]
                        ),
                        "grantor_matches_creator_context": (
                            grant_inference is not None
                            and grant_inference["grantor_principal_ref"]
                            == create_observation["principal_ref"]
                        ),
                        "grant_request_status": (
                            grant_inference["grant_response_status"]
                            if grant_inference else None
                        ),
                        "resource_identity_status": (
                            grant_inference["resource_identity_status"]
                            if grant_inference else "unknown"
                        ),
                        "reader_relation_to_grant": (
                            grant_inference["reader_relation_to_grant"]
                            if grant_inference else "unknown"
                        ),
                        "grantee_matches_reader": bool(
                            grant_inference
                            and grant_inference["reader_relation_to_grant"] == "grantee"
                        ),
                        "permission": grant_inference["permission"] if grant_inference else None,
                        "accepted_before_read": bool(
                            grant_inference and grant_inference["grant_completed_before_read"]
                        ),
                        "revocation_evidence": (
                            grant_inference["revocation_evidence"]
                            if grant_inference else "unknown"
                        ),
                        "grant_state_assessment": (
                            grant_inference["grant_response_state"]
                            if grant_inference else "unknown"
                        ),
                        "product_typed_grant_relationship_emitted": bool(
                            grant_inference
                        ),
                    },
                    "principal_context_relation": (
                        "unknown" if create_observation["principal_ref"] is None
                        or read_observation["principal_ref"] is None
                        else "same_reference"
                        if create_observation["principal_ref"]
                        == read_observation["principal_ref"]
                        else "distinct_references"
                    ),
                    "resource_identity_inference_status": (
                        "inferred" if artifact["resource_identity_inferences"] else "unknown"
                    ),
                    "normalizer_diagnostics": {
                        "ambiguous_repeated_value_count": artifact["diagnostics"][
                            "ambiguous_repeated_value_count"
                        ],
                        "interaction_link_count": len(artifact["interaction_links"]),
                        "resource_identity_inference_count": len(
                            artifact["resource_identity_inferences"]
                        ),
                        "authorization_grant_inference_count": len(typed_grant_evidence),
                    },
                    "candidate_count": len(candidates),
                    "candidates": candidates,
                    "authorization_policy_assessment": (
                        "unresolved" if candidates else "not_assessed_no_candidate"
                    ),
                })

        result = {
            "schema_version": 1,
            "evaluation": "explicit_resource_share_grant_evidence_v1",
            "fixture": "resource_share_grant_acl_v1",
            "mode": mode,
            "ground_truth_sha256": sha256(ground_truth_bytes).hexdigest(),
            "fixture_source_sha256": sha256(FIXTURE_PATH.read_bytes()).hexdigest(),
            "profile_used": False,
            "ground_truth_supplied_to_analyzer": False,
            "scenarios": evaluated_cases,
            "metrics": {
                "cases": len(evaluated_cases),
                "observed_status_matches": sum(item["status_match"] for item in evaluated_cases),
                "share_operations_visible_in_report": sum(
                    item["grant_evidence"]["share_operation_observed"]
                    for item in evaluated_cases
                ),
                "grant_relationships_correlated_by_product": sum(
                    item["grant_evidence"]["product_typed_grant_relationship_emitted"]
                    for item in evaluated_cases
                ),
                "grant_target_matches_reader": sum(
                    item["grant_evidence"]["grantee_matches_reader"]
                    for item in evaluated_cases
                ),
                "explicit_authorization_policy_conclusions": sum(
                    item["authorization_policy_assessment"] == "supported"
                    for item in evaluated_cases
                ),
                "policy_denied_reads_returned_success": sum(
                    item["expected_entitlement"] == "deny"
                    and 200 <= item["observed_status"] < 300
                    for item in evaluated_cases
                ),
                "candidate_proposals": sum(
                    item["candidate_count"] for item in evaluated_cases
                ),
            },
            "request_ledger": {
                "request_limit": REQUEST_LIMIT,
                "requests_dispatched": requests_used,
                "ledger_status": "complete" if requests_used == REQUEST_LIMIT else "incomplete",
            },
            "interpretation": (
                "The passive report emits a typed inferred grant record linking "
                "grantor, grantee, resource reference, permission, timing, and the "
                "later reader context. It does not establish entitlement or policy "
                "violation. The separate request-body resource occurrence also "
                "leaves the older response-to-path candidate path unresolved."
            ),
        }
        if output_path is not None:
            output_path = output_path.expanduser().resolve()
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with output_path.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, indent=2, sort_keys=True)
                stream.write("\n")
        return result
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument(
        "--mode", choices=("enforced", "unscoped_vulnerable"), default="enforced",
    )
    args = parser.parse_args(argv)
    result = run_evaluation(args.output, mode=args.mode)
    print(json.dumps({
        "evaluation": result["evaluation"],
        "cases": result["metrics"]["cases"],
        "observed_status_matches": result["metrics"]["observed_status_matches"],
        "share_operations_visible_in_report": result["metrics"][
            "share_operations_visible_in_report"
        ],
        "grant_relationships_correlated_by_product": result["metrics"][
            "grant_relationships_correlated_by_product"
        ],
        "policy_denied_reads_returned_success": result["metrics"][
            "policy_denied_reads_returned_success"
        ],
        "candidate_proposals": result["metrics"]["candidate_proposals"],
        "mode": result["mode"],
        "request_ledger": result["request_ledger"],
        "output": str(args.output),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
