"""Evaluate passive HAR evidence across a resource-sharing policy matrix.

The predeclared ground truth is used only by the evaluator. Each captured HAR
is analyzed through the ordinary profile-independent passive HAR API without
passing policy labels to candidate discovery.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import http.client
import json
from pathlib import Path
import secrets
import tempfile
from threading import Thread
from time import perf_counter
from urllib.parse import urlsplit

from fixtures.phase12.resource_share_acl import ResourceShareACLServer
from web_chain_cli.passive_har_discovery import analyze_har_inputs


ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH_PATH = ROOT / "data/authorization_boundary_eval_v1/ground-truth.json"
FIXTURE_PATH = ROOT / "fixtures/phase12/resource_share_acl.py"
DEFAULT_OUTPUT_PATH = ROOT / "data/authorization_boundary_eval_v1/results.json"
REQUEST_LIMIT = 11
CASE_ACTORS = {
    "creator_read": "creator",
    "shared_member_read": "shared_member",
    "unshared_account_read": "unshared_account",
    "anonymous_read": None,
}


def _read_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object in {path}")
    return value


def _send_local_request(
    origin: str,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    token: str | None = None,
) -> tuple[int, dict, dict]:
    parsed = urlsplit(origin)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ValueError("evaluation requests are restricted to the loopback fixture")
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    started = datetime.now(timezone.utc)
    timer_started = perf_counter()
    connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=3)
    try:
        encoded_body = (
            json.dumps(body, separators=(",", ":")).encode("utf-8")
            if body is not None else None
        )
        connection.request(method, path, body=encoded_body, headers=headers)
        response = connection.getresponse()
        response_text = response.read().decode("utf-8")
        status = response.status
    finally:
        connection.close()
    duration_ms = max(0.001, (perf_counter() - timer_started) * 1000)
    response_payload = json.loads(response_text)
    entry = {
        "startedDateTime": started.isoformat().replace("+00:00", "Z"),
        "time": duration_ms,
        "request": {
            "method": method,
            "url": origin + path,
            "headers": [{"name": name, "value": value} for name, value in headers.items()],
        },
        "response": {
            "status": status,
            "content": {
                "mimeType": "application/json",
                "text": response_text,
            },
        },
    }
    if body is not None:
        entry["request"]["postData"] = {
            "mimeType": "application/json",
            "text": json.dumps(body, separators=(",", ":")),
        }
    return status, response_payload, entry


def _candidate_summary(artifact: dict) -> list[dict]:
    return [
        {
            "observation_ids": candidate["observation_ids"],
            "authorization_grant_inference_ids": candidate[
                "authorization_grant_inference_ids"
            ],
            "reader_relation_to_grant": candidate["reader_relation_to_grant"],
            "reason_codes": candidate["reason_codes"],
            "semantic_assessment": candidate["semantic_assessment"],
            "resource_relationship_status": candidate["resource_relationship"]["status"],
            "principal_context_relation": candidate["resource_relationship"][
                "principal_context_relation"
            ],
            "missing_prerequisites": candidate["missing_prerequisites"],
            "validation_eligible": candidate["validation_eligible"],
        }
        for candidate in artifact["candidates"]
    ]


def run_evaluation(output_path: Path | None = None) -> dict:
    """Capture the four contexts, analyze each HAR, and write a safe summary."""
    ground_truth_bytes = GROUND_TRUTH_PATH.read_bytes()
    ground_truth = json.loads(ground_truth_bytes)
    if (ground_truth.get("schema_version") != 1
            or ground_truth.get("fixture") != "resource_share_acl_v1"):
        raise ValueError("unsupported authorization-boundary ground truth")
    cases = ground_truth.get("cases")
    if not isinstance(cases, list) or {item.get("case_id") for item in cases} != set(CASE_ACTORS):
        raise ValueError("ground truth does not contain the four predeclared cases")

    server = ResourceShareACLServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    setup_entries: list[dict] = []
    requests_used = 0

    def bounded_request(*args, **kwargs):
        nonlocal requests_used
        requests_used += 1
        if requests_used > REQUEST_LIMIT:
            raise RuntimeError("authorization evaluation request budget exceeded")
        return _send_local_request(origin, *args, **kwargs)

    try:
        accounts = {
            name: {
                "handle": f"{name}-{secrets.token_hex(5)}",
                "passphrase": secrets.token_urlsafe(18),
            }
            for name in ("creator", "shared_member", "unshared_account")
        }
        for account in accounts.values():
            status, _response, entry = bounded_request(
                "POST", "/accounts", body=account,
            )
            if status != 201:
                raise RuntimeError("fixture account setup failed")
            setup_entries.append(entry)

        tokens = {}
        for name, account in accounts.items():
            status, response, entry = bounded_request(
                "POST", "/sessions", body=account,
            )
            if status != 200:
                raise RuntimeError("fixture session setup failed")
            tokens[name] = response["session"]["access_token"]
            setup_entries.append(entry)

        status, created, create_entry = bounded_request(
            "POST",
            "/api/documents",
            body={
                "title": "boundary-evaluation-document",
                "shared_with": [accounts["shared_member"]["handle"]],
            },
            token=tokens["creator"],
        )
        if status != 201:
            raise RuntimeError("fixture document creation failed")
        document_id = created["document"]["id"]
        setup_entries.append(create_entry)

        with tempfile.TemporaryDirectory(prefix="authorization-boundary-eval-") as temp:
            temp_root = Path(temp)
            evaluated_cases = []
            for ground_case in cases:
                actor = CASE_ACTORS[ground_case["case_id"]]
                token = tokens.get(actor) if actor is not None else None
                read_path = f"/api/documents/{document_id}"
                status, _response, read_entry = bounded_request(
                    "GET", read_path, token=token,
                )
                har_path = temp_root / f"{ground_case['case_id']}.har"
                entries = [*setup_entries, read_entry]
                har_path.write_text(
                    json.dumps({"log": {"version": "1.2", "entries": entries}}),
                    encoding="utf-8",
                )

                report = analyze_har_inputs([har_path], origin)
                artifact, = report["artifacts"]
                read_source_reference = f"HAR-{len(entries) - 1:04d}"
                read_observation = next(
                    item for item in artifact["observations"]
                    if item["source_reference"] == read_source_reference
                )
                create_observation = next(
                    item for item in artifact["observations"]
                    if item["method"] == "POST"
                    and item["route_template"] == "/api/documents"
                )
                create_principal = create_observation["principal_ref"]
                read_principal = read_observation["principal_ref"]
                principal_relation = (
                    "unknown" if create_principal is None or read_principal is None
                    else "same_reference" if create_principal == read_principal
                    else "distinct_references"
                )
                inferences = artifact["resource_identity_inferences"]
                candidates = _candidate_summary(artifact)
                expected_status = ground_case["expected_status"]
                evaluated_cases.append({
                    "case_id": ground_case["case_id"],
                    "context": ground_case["context"],
                    "expected_entitlement": ground_case["expected_entitlement"],
                    "expected_status": expected_status,
                    "observed_status": status,
                    "status_match": status == expected_status,
                    "principal_context_relation": principal_relation,
                    "resource_identity_inference_status": (
                        "inferred" if inferences else "unknown"
                    ),
                    "candidate_count": len(candidates),
                    "candidates": candidates,
                    "authorization_policy_assessment": (
                        "unresolved" if candidates else "not_assessed_no_candidate"
                    ),
                })

        result = {
            "schema_version": 1,
            "evaluation": "resource_share_acl_authorization_boundary_v1",
            "fixture": "resource_share_acl_v1",
            "ground_truth_sha256": sha256(ground_truth_bytes).hexdigest(),
            "fixture_source_sha256": sha256(FIXTURE_PATH.read_bytes()).hexdigest(),
            "profile_used": False,
            "ground_truth_supplied_to_analyzer": False,
            "scenarios": evaluated_cases,
            "metrics": {
                "cases": len(evaluated_cases),
                "observed_status_matches": sum(item["status_match"] for item in evaluated_cases),
                "cases_with_resource_identity_inference": sum(
                    item["resource_identity_inference_status"] == "inferred"
                    for item in evaluated_cases
                ),
                "explicit_authorization_policy_conclusions": sum(
                    item["authorization_policy_assessment"] == "supported"
                    for item in evaluated_cases
                ),
                "all_policy_assessments_unresolved_or_unassessed": all(
                    item["authorization_policy_assessment"]
                    in {"unresolved", "not_assessed_no_candidate"}
                    for item in evaluated_cases
                ),
            },
            "request_ledger": {
                "request_limit": REQUEST_LIMIT,
                "requests_dispatched": requests_used,
                "ledger_status": "complete" if requests_used == REQUEST_LIMIT else "incomplete",
            },
            "interpretation": (
                "Observed response statuses and inferred resource identity do not "
                "establish whether a successful reader was entitled to access the "
                "resource. Policy conclusions remain unresolved without independent "
                "authorization-boundary evidence."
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
    args = parser.parse_args(argv)
    result = run_evaluation(args.output)
    print(json.dumps({
        "evaluation": result["evaluation"],
        "cases": result["metrics"]["cases"],
        "observed_status_matches": result["metrics"]["observed_status_matches"],
        "cases_with_resource_identity_inference": result["metrics"][
            "cases_with_resource_identity_inference"
        ],
        "authorization_policy_conclusions": result["metrics"][
            "explicit_authorization_policy_conclusions"
        ],
        "request_ledger": result["request_ledger"],
        "output": str(args.output),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
