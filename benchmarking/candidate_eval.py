"""Evaluate passive candidate proposals against explicit controlled labels."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding


DEFAULT_DATASET = Path(__file__).resolve().parents[1] / "data/candidate_eval_v1/cases.json"
_CATEGORIES = {"positive", "negative", "incomplete", "conflicting", "unfamiliar"}


def _proposal_signature(proposal, operations, observations):
    roles = {}
    for role, operation_id in proposal.operation_roles:
        operation = operations[operation_id]
        roles[role] = sorted(
            observations[item].source_reference for item in operation.observation_ids
            if observations[item].source_reference is not None
        )
    return {"family": proposal.family, "roles": roles}


def _matches(proposal_signature, label):
    return (proposal_signature["family"] == label["family"]
            and set(proposal_signature["roles"]) == set(label["roles"])
            and all(reference in proposal_signature["roles"][role]
                    for role, reference in label["roles"].items()))


def _generate(observations, profile):
    inventory = build_operation_inventory(observations)
    readiness = assess_contract_readiness(inventory, profile)
    return inventory, readiness, analyze_offline_candidates(inventory, readiness)


def evaluate_dataset(dataset: dict) -> dict:
    """Return reproducible counts and per-case evidence checks, with no requests."""
    if not isinstance(dataset, dict) or dataset.get("schema_version") != 1:
        raise ValueError("candidate dataset must use schema_version 1")
    cases = dataset.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("candidate dataset needs a nonempty cases list")
    dataset_id = dataset.get("dataset_id")
    if not isinstance(dataset_id, str) or not dataset_id:
        raise ValueError("candidate dataset needs a dataset_id")
    case_ids = set()
    rows = []
    true_positive = false_positive = false_negative = 0
    labelled_relationship_count = proposed_relationship_count = 0
    observable_positive = observable_detected = 0
    negative_cases = negative_cases_with_proposals = 0
    all_traceable = all_profile_independent = all_deterministic = True
    all_duplication_invariant = True

    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each case must be an object")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id or case_id in case_ids:
            raise ValueError("case IDs must be nonempty and unique")
        case_ids.add(case_id)
        category = case.get("category")
        if category not in _CATEGORIES:
            raise ValueError(f"invalid category in {case_id}")
        findings = case.get("findings")
        labels = case.get("expected_relations")
        if not isinstance(findings, list) or not isinstance(labels, list):
            raise ValueError(f"case {case_id} needs findings and expected_relations lists")
        observations = [observation_from_finding(item) for item in findings]
        if any(item is None for item in observations):
            raise ValueError(f"case {case_id} contains an unusable finding")
        references = [item.source_reference for item in observations]
        if any(reference is None for reference in references) or len(set(references)) != len(references):
            raise ValueError(f"case {case_id} needs distinct safe finding IDs")
        for label in labels:
            if (not isinstance(label, dict) or set(label) != {"family", "roles"}
                    or not isinstance(label["family"], str)
                    or not isinstance(label["roles"], dict)
                    or not label["roles"]
                    or any(not isinstance(role, str) or not isinstance(reference, str)
                           for role, reference in label["roles"].items())):
                raise ValueError(f"case {case_id} has an invalid relation label")
        if category == "negative" and labels:
            raise ValueError(f"negative case {case_id} cannot have positive labels")

        profile = case.get("profile")
        if profile is not None and not isinstance(profile, dict):
            raise ValueError(f"case {case_id} profile must be an object")
        case_analysis = case.get("case_analysis")
        if case_analysis is not None and (
            not isinstance(case_analysis, dict)
            or set(case_analysis) != {"assumption_tested", "distinguishing_evidence",
                                      "additional_evidence_needed"}
            or any(not isinstance(value, str) or not value.strip()
                   for value in case_analysis.values())
        ):
            raise ValueError(f"case {case_id} needs a complete case_analysis object")
        inventory, readiness, analysis = _generate(observations, profile)
        proposals = analysis.proposals
        reversed_inventory, _, reversed_analysis = _generate(list(reversed(observations)), profile)
        rotated = observations[1:] + observations[:1]
        rotated_inventory, _, rotated_analysis = _generate(rotated, profile)
        _, _, no_profile_analysis = _generate(observations, None)
        deterministic = (inventory == reversed_inventory == rotated_inventory
                         and analysis == reversed_analysis == rotated_analysis)
        profile_independent = analysis == no_profile_analysis
        repeated = deepcopy(findings[0])
        repeated["finding_id"] = "DUP-" + sha256(case_id.encode()).hexdigest()[:16]
        repeated["source"] = "har" if repeated.get("source") != "har" else "openapi"
        repeated_observation = observation_from_finding(repeated)
        if repeated_observation is None:
            raise ValueError(f"case {case_id} cannot be duplicated safely")
        _, _, repeated_analysis = _generate(observations + [repeated_observation], profile)
        def assessment_signature(items):
            return sorted((item.candidate_id, item.family, item.uncertainty,
                           item.lifecycle, item.validation_eligible) for item in items)
        duplication_invariant = (assessment_signature(proposals)
                                 == assessment_signature(repeated_analysis.proposals))
        all_deterministic &= deterministic
        all_profile_independent &= profile_independent
        all_duplication_invariant &= duplication_invariant

        observation_by_id = {item.observation_id: item for item in inventory.observations}
        operation_by_id = {item.operation_id: item for item in inventory.operations}
        signatures = []
        traceable = True
        for proposal in proposals:
            if any(operation_id not in operation_by_id for _, operation_id in proposal.operation_roles):
                traceable = False
                continue
            expected_ids = {item for _, operation_id in proposal.operation_roles
                            for item in operation_by_id[operation_id].observation_ids}
            if set(proposal.observation_ids) != expected_ids or not expected_ids <= observation_by_id.keys():
                traceable = False
            if any(not set(signal.observation_ids) <= expected_ids or not signal.observation_ids
                   for signal in proposal.trigger_signals):
                traceable = False
            signatures.append(_proposal_signature(proposal, operation_by_id, observation_by_id))
        if any(not set(rejection.observation_ids) <= observation_by_id.keys()
               for rejection in analysis.rejections):
            traceable = False
        all_traceable &= traceable

        matched_labels = set()
        case_tp = case_fp = 0
        judgements = []
        for proposal, signature in zip(proposals, signatures):
            match = next((index for index, label in enumerate(labels)
                          if index not in matched_labels and _matches(signature, label)), None)
            if match is None:
                case_fp += 1
            else:
                matched_labels.add(match)
                case_tp += 1
            judgements.append({
                "candidate_id": proposal.candidate_id,
                "judgement": "matched" if match is not None else "false_positive",
                "matched_label_index": match,
                "reason_codes": list(proposal.reason_codes),
                "observation_ids": list(proposal.observation_ids),
                "trigger_signals": [asdict(signal) for signal in proposal.trigger_signals],
                "assumptions": list(proposal.assumptions),
                "missing_semantic_evidence": list(proposal.missing_semantic_evidence),
                "uncertainty": proposal.uncertainty,
                "validation_eligible": proposal.validation_eligible,
                "lifecycle": asdict(proposal.lifecycle),
                "resource_relationship": asdict(proposal.resource_relationship),
                "error_cause": ("structural fields do not establish shared workflow"
                                if match is None and proposal.uncertainty == "structural_only"
                                else None),
            })
        case_fn = len(labels) - len(matched_labels)
        labelled_relationship_count += len(labels)
        proposed_relationship_count += len(proposals)
        true_positive += case_tp
        false_positive += case_fp
        false_negative += case_fn
        for index, label in enumerate(labels):
            if set(label["roles"].values()) <= set(references):
                observable_positive += 1
                observable_detected += index in matched_labels
        if category == "negative":
            negative_cases += 1
            negative_cases_with_proposals += bool(proposals)
        rows.append({
            "case_id": case_id, "category": category,
            "expected_relationships": len(labels), "proposed_candidates": len(proposals),
            "candidate_ids": [item.candidate_id for item in proposals],
            "case_analysis": case_analysis,
            "proposal_judgements": judgements,
            "rejected_relationships": [asdict(item) for item in analysis.rejections],
            "omitted_rejections": analysis.omitted_rejections,
            "missed_relations": [labels[index] for index in range(len(labels))
                                 if index not in matched_labels],
            "missed_relation_diagnostics": [
                {"label_index": index,
                 "reason": ("LABELLED_OPERATION_NOT_OBSERVED" if not set(label["roles"].values()) <= set(references)
                            else "NO_SUPPORTED_RELATIONSHIP_PROPOSED"),
                 "additional_evidence": ("observe the missing operation and its input or output metadata"
                                         if not set(label["roles"].values()) <= set(references)
                                         else "confirm compatible operation roles and field meanings")}
                for index, label in enumerate(labels) if index not in matched_labels],
            "true_positive": case_tp, "false_positive": case_fp, "false_negative": case_fn,
            "diagnostic_reason_codes": sorted({part.reason_code for contract in readiness.contracts
                                               for part in contract.prerequisites}),
            "traceable": traceable, "profile_independent": profile_independent,
            "deterministic": deterministic,
            "source_duplication_preserves_assessment": duplication_invariant,
        })

    report = {
        "schema_version": 1, "dataset_id": dataset_id,
        "case_count": len(rows),
        "labelled_relationship_count": labelled_relationship_count,
        "proposed_relationship_count": proposed_relationship_count,
        "metrics": {
            "true_positive": true_positive, "false_positive": false_positive,
            "false_negative": false_negative,
            "precision": true_positive / (true_positive + false_positive)
            if true_positive + false_positive else None,
            "recall_all_labelled": true_positive / (true_positive + false_negative)
            if true_positive + false_negative else None,
            "recall_with_all_labelled_operations_present": observable_detected / observable_positive
            if observable_positive else None,
            "negative_case_false_positive_rate": negative_cases_with_proposals / negative_cases
            if negative_cases else None,
            "negative_case_count": negative_cases,
            "negative_cases_with_proposals": negative_cases_with_proposals,
            "all_proposals_traceable": all_traceable,
            "profile_independent": all_profile_independent,
            "input_order_independent": all_deterministic,
            "source_duplication_preserves_assessment": all_duplication_invariant,
        },
        "cases": rows,
    }
    return json.loads(json.dumps(report))


def evaluate_file(path: Path) -> dict:
    data = path.read_bytes()
    result = evaluate_dataset(json.loads(data))
    result["dataset_sha256"] = sha256(data).hexdigest()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate offline candidate proposals against controlled labels.")
    parser.add_argument("dataset", nargs="?", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--output", type=Path, help="Write machine-readable JSON to this file.")
    args = parser.parse_args(argv)
    report = evaluate_file(args.dataset)
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    else:
        print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
