"""Replay saved AI proposals or fixed synthetic proposals through the gate offline."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from ai.config import AIConfig
from ai.discovery.result_manager import TARGET_ORIGIN, _case_har, evaluate_case
from ai.providers.base import ProviderCompletion
from benchmarking.ai_semantic_discovery_eval import DATASET_DIR
from evidence.passive_dependencies import infer_passive_dependencies_from_har


class ReplayProvider:
    """Return stored proposal objects without a network request."""

    def __init__(self, proposals):
        self.proposals = proposals

    def complete(self, **_kwargs):
        return ProviderCompletion(json.dumps({"proposals": self.proposals}), "offline", "offline")


def _fixture_proposal(case):
    with TemporaryDirectory(prefix="gate-offline-") as directory:
        path = Path(directory) / "fixture.har"
        path.write_bytes(_case_har(case))
        inventory = infer_passive_dependencies_from_har(path, TARGET_ORIGIN).inventory
    observations = {item.source_reference: item.observation_id for item in inventory.observations}
    operation_ids = {observation_id: item.operation_id
                     for item in inventory.operations for observation_id in item.observation_ids}
    source, target = (case["labelled_relationships"][0] if case["labelled_relationships"]
                      else (0, len(case["entries"]) - 1))
    source_ref, target_ref = (observations[f"HAR-{index:04d}"] for index in (source, target))
    return [{
        "proposal_id": "AI-P-offline",
        "relationship_type": "workflow_dependency",
        "source_operation_ids": [operation_ids[source_ref]],
        "target_operation_ids": [operation_ids[target_ref]],
        "evidence_refs": [source_ref, target_ref],
        "explanation": "Offline fixture proposal for evidence-gate evaluation.",
        "assumptions": [], "missing_evidence": [], "uncertainty": "high",
    }]


def evaluate_offline(*, split="causal_gate_holdout", saved_report=None):
    manifest = json.loads((DATASET_DIR / f"{split}.json").read_text(encoding="utf-8"))
    saved_cases = {}
    if saved_report:
        saved = json.loads(Path(saved_report).read_text(encoding="utf-8"))
        if saved["label_manifest_sha256"] != sha256(
                (DATASET_DIR / f"{split}.json").read_bytes()).hexdigest():
            raise ValueError("saved report does not match the selected manifest")
        saved_cases = {item["case_id"]: item for item in saved["cases"]}
    config = AIConfig(enabled=True, provider="gemini", model="offline", api_key="offline")
    rows = []
    for case in manifest["cases"]:
        prior = saved_cases.get(case["case_id"])
        if saved_report and (not prior or prior["discovery"]["status"] != "completed"):
            rows.append({"case_id": case["case_id"], "status": "no_valid_saved_proposal"})
            continue
        proposals = prior["discovery"]["proposals"] if saved_report else _fixture_proposal(case)
        current = evaluate_case(case, config=config, mode="ai_only",
                                provider=ReplayProvider(proposals))
        decisions = [gate for item in current["proposal_classifications"]
                     for gate in item["evidence_gate"]]
        rows.append({"case_id": case["case_id"], "status": current["discovery"]["status"],
                     "decisions": decisions, "labelled_pairs": len(current["labelled_pairs"]),
                     "retained_true_pairs": current["gated_correct"],
                     "false_positives": current["gated_false_positives"]})
    return {"split": split, "source": "saved_valid_proposals" if saved_report else "fixed_fixture_proposals",
            "case_count": len(rows), "status_counts": dict(Counter(row["status"] for row in rows)),
            "cases": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", default="causal_gate_holdout")
    parser.add_argument("--saved-report", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    report = evaluate_offline(split=args.split, saved_report=args.saved_report)
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        if args.output.exists():
            parser.error("output path already exists")
        args.output.write_text(serialized, encoding="utf-8")
    print(serialized)


if __name__ == "__main__":
    main()
