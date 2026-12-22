"""Replay the saved Forged Review effect as a five-component positive control."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from urllib.parse import urljoin


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from web_chain_cli.finding_search import search_finding_chains


CAPTURE = ROOT / "data/tier_a_measurement/f1/evidence-input.json"
CAPTURE_SUMMARY = ROOT / "data/tier_a_measurement/f1/capture-summary.json"
PRIOR_E1 = ROOT / "reports/evaluation/forged-review-candidate-validation-array-match-e1dcb7728882.json"
FIXTURE = ROOT / "research/chain-recovery/forged-review-f1-fixture.json"
MEASUREMENT = ROOT / "research/chain-recovery/forged-review-measurement.json"

# These case-specific labels were assigned after the effect was observed. They
# replay a known path; they do not measure blind discovery or model generation.
STEPS = (
    ("actor_registration", (), (("account", "actor", "registered"),)),
    ("actor_login", (("account", "actor", "registered"),),
     (("session", "actor", "authenticated"),)),
    ("other_registration", (), (("identity", "other", "available"),)),
    ("review_write", (("session", "actor", "authenticated"),
                      ("identity", "other", "available")),
     (("review", "target", "marker_submitted"),)),
    ("review_readback", (("review", "target", "marker_submitted"),),
     (("review", "target", "other_author_confirmed"),)),
)
GOAL = {"object_type": "review", "identity": "target", "name": "other_author_confirmed"}
EXPECTED_COMPONENTS = frozenset(f"F-{i:03d}" for i in range(1, 6))


def _predicate(parts):
    return {"object_type": parts[0], "identity": parts[1], "name": parts[2],
            "status": "observed"}


def build_fixture():
    capture_bytes = CAPTURE.read_bytes()
    envelope = json.loads(capture_bytes)
    summary = json.loads(CAPTURE_SUMMARY.read_text())
    prior_e1_bytes = PRIOR_E1.read_bytes()
    prior = json.loads(prior_e1_bytes)
    if (len(envelope["findings"]) != len(STEPS)
            or summary["effect_observed"] is not True
            or summary["actor_output_mismatch"] is not True
            or prior["evidence_grade"] != "E1"
            or prior["chain_outcome"] != "confirmed"):
        raise ValueError("saved Forged Review effect or prior E1 is incomplete")

    findings = []
    for index, (finding, annotation) in enumerate(zip(envelope["findings"], STEPS), 1):
        role, prerequisites, outputs = annotation
        ref, raw = next(iter(finding["evidence_spans"].items()))
        response = json.loads(raw)["observed_responses"][0]
        checks = response.get("confirmation_assertions") or response.get("assertions") or []
        path = response["path"]
        normalized = {
            "method": response["method"], "path": path,
            "status": response["status"],
            "request_completed": response.get("request_completed") is True,
            "actor_output_mismatch": response.get("actor_output_mismatch") is True,
            "assertions": [{"name": check.get("name"), "passed": check.get("passed"),
                            "strength": check.get("strength")}
                           for check in checks if isinstance(check, dict)],
            "response_json_paths": response.get("response_json_paths", []),
        }
        findings.append({
            "finding_id": f"F-{index:03d}",
            "value": urljoin(envelope["target_origin"] + "/", path.lstrip("/")),
            "evidence_spans": {ref: json.dumps(normalized, sort_keys=True)},
            "chain_annotation": {
                "status": "reviewed", "evidence_refs": [ref],
                "preconditions": [_predicate(item) for item in prerequisites],
                "capabilities": [_predicate(item) for item in outputs],
            },
            "source_record_id": finding["record_id"],
            "fixture_role": role,
        })
    if not any(assertion["name"] == "json_array_contains" and assertion["passed"]
               and assertion["strength"] == "strong"
               for span in findings[-1]["evidence_spans"].values()
               for assertion in json.loads(span)["assertions"]):
        raise ValueError("readback lacks a strong author and marker confirmation")
    return {
        "schema_version": 1,
        "dataset_id": "forged-review-f1-observed-positive-control",
        "source_capture": str(CAPTURE.relative_to(ROOT)),
        "source_capture_sha256": hashlib.sha256(capture_bytes).hexdigest(),
        "prior_e1_validation": str(PRIOR_E1.relative_to(ROOT)),
        "prior_e1_sha256": hashlib.sha256(prior_e1_bytes).hexdigest(),
        "prior_e1_grade": prior["evidence_grade"],
        "prior_e1_review_decision": prior["review_decision"]["status"],
        "annotation_note": (
            "The five linked steps come from the later F1 effect capture; the prior "
            "reviewer-edited E1 validation is a separate run. Case-specific predicates "
            "were authored after observing the effect. This is positive-control replay, "
            "not held-out model generation or blind ranking."
        ),
        "goal": GOAL,
        "expected_components": sorted(EXPECTED_COMPONENTS),
        "observed_order": [f"F-{i:03d}" for i in range(1, 6)],
        "findings": findings,
    }


def measure(fixture):
    report = search_finding_chains(
        fixture["findings"], goal=fixture["goal"], max_depth=5,
        max_states=256, max_results=100,
    )
    candidates = report["candidates"]
    # The two registrations are independent. Any order satisfying the recorded
    # prerequisites is a recovery of the same five-component effect.
    matching = [item for item in candidates
                if len(item["path"]) == 5 and set(item["path"]) == EXPECTED_COMPONENTS]
    ranks = [item["rank"] for item in matching]
    return {
        "schema_version": 1,
        "dataset_id": fixture["dataset_id"],
        "source_capture_sha256": fixture["source_capture_sha256"],
        "candidate_count": len(candidates),
        "expected_components": fixture["expected_components"],
        "recovered_ranks": ranks,
        "recovery_at_1": 1 in ranks,
        "precision_at_1": {"value": float(1 in ranks), "returned_k": min(1, len(candidates))},
        "recovered_candidate": matching[0] if matching else None,
        "diagnostics": report["diagnostics"],
        "interpretation": (
            "A post-hoc annotated, known Forged Review effect was replayed. "
            "The prior E1 validation was reviewer-edited and is a separate run. "
            "This result does not measure model-authored candidate quality or semantic ranking precision."
        ),
    }


def main():
    fixture = build_fixture()
    result = measure(fixture)
    FIXTURE.write_text(json.dumps(fixture, indent=2) + "\n")
    MEASUREMENT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"candidate_count": result["candidate_count"],
                      "recovered_ranks": result["recovered_ranks"],
                      "precision_at_1": result["precision_at_1"]}, indent=2))


if __name__ == "__main__":
    main()
