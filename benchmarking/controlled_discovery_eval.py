"""Score pre-labelled controlled application operation inventories offline."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path

from benchmarking.candidate_eval import _matches, _proposal_signature
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "data/controlled_discovery_v1"


def evaluate(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    split = path.stem.removesuffix("_applications")
    truth = json.loads(
        path.with_name(f"{split}_ground_truth.json").read_text(encoding="utf-8")
    )
    if data.get("schema_version") != 1 or not isinstance(data.get("applications"), list):
        raise ValueError("controlled discovery dataset needs schema_version 1 and applications")
    if truth.get("schema_version") != 1 or not isinstance(truth.get("applications"), dict):
        raise ValueError("ground truth must be stored separately by application ID")

    app_ids = set()
    rows = []
    tp = fp = fn = 0
    labelled = proposed = 0
    traceable = input_order_independent = True

    for app in data["applications"]:
        app_id = app.get("case_id")
        findings = app.get("findings")
        labels = truth["applications"].get(app_id)
        if (not isinstance(app_id, str) or app_id in app_ids
                or not isinstance(findings, list) or not isinstance(labels, list)):
            raise ValueError("application cases need unique IDs and finding/label lists")
        app_ids.add(app_id)
        observations = [observation_from_finding(item) for item in findings]
        if any(item is None for item in observations):
            raise ValueError(f"{app_id} has unusable evidence")

        finding_ids = {
            item.get("finding_id") for item in findings if isinstance(item, dict)
        }
        for label in labels:
            roles = label.get("roles") if isinstance(label, dict) else None
            unavailable = label.get("unavailable_role_refs", []) if isinstance(label, dict) else None
            if (not isinstance(roles, dict) or not roles
                    or any(not isinstance(ref, str) for ref in roles.values())
                    or not isinstance(unavailable, list)
                    or any(not isinstance(ref, str) for ref in unavailable)):
                raise ValueError(f"{app_id} contains a ground-truth label without role references")
            missing_refs = set(roles.values()) - finding_ids
            if missing_refs != set(unavailable):
                raise ValueError(
                    f"{app_id} ground-truth unavailable_role_refs do not match the missing findings"
                )

        inventory = build_operation_inventory(observations)
        analysis = analyze_offline_candidates(inventory, assess_contract_readiness(inventory))
        reversed_inventory = build_operation_inventory(list(reversed(observations)))
        reversed_analysis = analyze_offline_candidates(
            reversed_inventory, assess_contract_readiness(reversed_inventory)
        )
        case_order_independent = analysis == reversed_analysis

        op_by_id = {item.operation_id: item for item in inventory.operations}
        obs_by_id = {item.observation_id: item for item in inventory.observations}
        app_tp = app_fp = 0
        matched = set()
        judgements = []
        for proposal in analysis.proposals:
            signature = _proposal_signature(proposal, op_by_id, obs_by_id)
            index = next(
                (i for i, label in enumerate(labels)
                 if i not in matched and _matches(signature, label)),
                None,
            )
            if index is None:
                app_fp += 1
            else:
                app_tp += 1
                matched.add(index)
            judgements.append({
                "candidate_id": proposal.candidate_id,
                "judgement": "matched" if index is not None else "false_positive",
                "label_index": index,
                "uncertainty": proposal.uncertainty,
                "resource_relationship": asdict(proposal.resource_relationship),
                "trigger_signals": [asdict(item) for item in proposal.trigger_signals],
                "validation_eligible": proposal.validation_eligible,
            })

        app_fn = len(labels) - len(matched)
        tp += app_tp
        fp += app_fp
        fn += app_fn
        labelled += len(labels)
        proposed += len(analysis.proposals)
        case_traceable = all(
            set(item.observation_ids) <= obs_by_id.keys() for item in analysis.proposals
        )
        traceable &= case_traceable
        input_order_independent &= case_order_independent
        rows.append({
            "case_id": app_id,
            "fixture_id": app.get("fixture_id"),
            "profile_free_discovery": app.get("profile_free_discovery") is True,
            "labelled_relationships": len(labels),
            "proposed_relationships": len(analysis.proposals),
            "correct_matches": app_tp,
            "false_positives": app_fp,
            "missed_relationships": app_fn,
            "proposal_judgements": judgements,
            "missed_labels": [
                label for i, label in enumerate(labels) if i not in matched
            ],
            "input_order_independent": case_order_independent,
            "all_proposals_traceable": case_traceable,
        })

    if set(truth["applications"]) != app_ids:
        raise ValueError("ground truth application IDs must exactly match discovery inputs")
    profile_free = all(row["profile_free_discovery"] for row in rows)
    return {
        "schema_version": 1,
        "dataset_id": data["dataset_id"],
        "application_case_count": len(rows),
        "ground_truth_dataset_id": truth["dataset_id"],
        "labelled_relationship_count": labelled,
        "proposed_relationship_count": proposed,
        "correct_match_count": tp,
        "false_positive_count": fp,
        "missed_relationship_count": fn,
        "metrics": {
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "profile_free_discovery": profile_free,
            "input_order_independent": input_order_independent,
            "all_proposals_traceable": traceable,
        },
        "applications": rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("split", choices=("development", "holdout"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = evaluate(DEFAULT_DIR / f"{args.split}_applications.json")
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
