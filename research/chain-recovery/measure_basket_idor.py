"""Replay the saved Basket IDOR E1 evidence through reviewed finding search."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urljoin


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from web_chain_cli.finding_search import search_finding_chains


SOURCE = ROOT / "reports/evaluation/basket-idor-candidate-validation-model-authored-CT-c0b962606331-run.json"
FIXTURE = ROOT / "research/chain-recovery/basket-idor-e1-fixture.json"
DEFAULT_OUTPUT = ROOT / "research/chain-recovery/basket-idor-measurement.json"

STEP_ANNOTATIONS = (
    {"name": "owner_registration", "preconditions": [],
     "capabilities": [["account", "owner", "registered"]]},
    {"name": "owner_login", "preconditions": [["account", "owner", "registered"]],
     "capabilities": [["basket_id", "owner", "available"],
                      ["session", "owner", "authenticated"]]},
    {"name": "actor_registration", "preconditions": [],
     "capabilities": [["account", "actor", "registered"]]},
    {"name": "actor_login", "preconditions": [["account", "actor", "registered"]],
     "capabilities": [["session", "actor", "authenticated"]]},
    {"name": "foreign_basket_read",
     "preconditions": [["basket_id", "owner", "available"],
                       ["session", "actor", "authenticated"]],
     "capabilities": [["data", "owner_basket", "readable_by_actor"]]},
)

GOAL = {"object_type": "data", "identity": "owner_basket", "name": "readable_by_actor"}
EXPECTED_PATH = ["F-001", "F-002", "F-003", "F-004", "F-005"]


def _predicate(parts):
    return {"object_type": parts[0], "identity": parts[1], "name": parts[2],
            "status": "observed"}


def build_fixture():
    source_bytes = SOURCE.read_bytes()
    source = json.loads(source_bytes)
    linked = source["linked_evidence"]["records"]
    findings = []
    for index, annotation in enumerate(STEP_ANNOTATIONS, 1):
        record = linked[index - 1]
        ref = f"E{index:02d}_linked_request_principal_response"
        raw = record["evidence_spans"][ref]
        payload = json.loads(raw)
        response = payload["observed_responses"][0]
        path = re.sub(r"(/rest/basket/)\d+", r"\1{owner_basket_id}", response["path"])
        checks = response.get("confirmation_assertions") or response.get("assertions") or []
        summary = {
            "method": response["method"],
            "path": path,
            "status": response["status"],
            "request_completed": response.get("request_completed") is True,
            "assertions": [
                {"name": item.get("name"), "passed": item.get("passed"),
                 "strength": item.get("strength")}
                for item in checks if isinstance(item, dict)
            ],
            "response_json_paths": response.get("response_json_paths", []),
        }
        finding_id = f"F-{index:03d}"
        preconditions = [_predicate(item) for item in annotation["preconditions"]]
        capabilities = [_predicate(item) for item in annotation["capabilities"]]
        findings.append({
            "finding_id": finding_id,
            "value": urljoin("http://127.0.0.1:3000/", path.lstrip("/")),
            "evidence_spans": {ref: json.dumps(summary, sort_keys=True)},
            "chain_annotation": {
                "status": "reviewed", "evidence_refs": [ref],
                "preconditions": preconditions, "capabilities": capabilities,
            },
            "source_record_id": record["record_id"],
            "fixture_role": annotation["name"],
        })
    return {
        "schema_version": 1,
        "dataset_id": "basket-idor-model-authored-e1-known-chain",
        "source_report": str(SOURCE.relative_to(ROOT)),
        "source_report_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "source_candidate_id": source["candidate_id"],
        "source_evidence_grade": source["evidence_grade"],
        "source_chain_outcome": source["chain_outcome"],
        "annotation_note": (
            "Case-specific annotations were authored after the saved E1 result was known. "
            "This is a positive-control replay, not a blind discovery or independent annotation study."
        ),
        "goal": GOAL,
        "expected_path": EXPECTED_PATH,
        "findings": findings,
    }


def measure(fixture):
    report = search_finding_chains(
        fixture["findings"], goal=fixture["goal"], max_depth=5,
        max_states=256, max_results=100,
    )
    candidates = report["candidates"]
    positive_paths = {tuple(fixture["expected_path"])}
    ranks = [item["rank"] for item in candidates
             if tuple(item["path"]) in positive_paths]
    top_one = candidates[:1]
    top_five = candidates[:5]
    p_at_1 = sum(tuple(item["path"]) in positive_paths for item in top_one) / len(top_one) if top_one else 0.0
    p_at_5 = sum(tuple(item["path"]) in positive_paths for item in top_five) / len(top_five) if top_five else 0.0
    return {
        "schema_version": 1,
        "dataset_id": fixture["dataset_id"],
        "source_report_sha256": fixture["source_report_sha256"],
        "candidate_count": len(candidates),
        "expected_path": fixture["expected_path"],
        "recovered_ranks": ranks,
        "recovery_at_1": bool(ranks and ranks[0] == 1),
        "precision_at_1": {"value": round(p_at_1, 4), "returned_k": len(top_one)},
        "precision_at_5": {"value": round(p_at_5, 4), "returned_k": len(top_five)},
        "recovered_candidate": next(
            (item for item in candidates if tuple(item["path"]) in positive_paths), None,
        ),
        "diagnostics": report["diagnostics"],
        "interpretation": (
            "One known positive path was recovered. Only one candidate was generated and "
            "the fixture has no negative labels, so precision values describe this positive-control replay only."
        ),
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    fixture = build_fixture()
    result = measure(fixture)
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "complete",
        "candidate_count": result["candidate_count"],
        "recovered_ranks": result["recovered_ranks"],
        "precision_at_1": result["precision_at_1"],
        "precision_at_5": result["precision_at_5"],
        "fixture": str(FIXTURE.relative_to(ROOT)),
        "measurement": str(args.output.relative_to(ROOT)),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
