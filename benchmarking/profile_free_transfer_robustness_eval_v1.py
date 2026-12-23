"""Freeze profile-free HAR outputs, then score a small transfer robustness set."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from web_chain_cli.passive_har_discovery import analyze_har_inputs  # noqa: E402


DATA_ROOT = ROOT / "data/profile_free_transfer_v1/robustness"
CASE_ROOT = DATA_ROOT / "cases"
GROUND_TRUTH_PATH = ROOT / "data/profile_free_transfer_v1/robustness-ground-truth.json"
DEFAULT_OUTPUT_DIR = DATA_ROOT / "runs/robustness-01"
SOURCE_PATHS = (
    ROOT / "normalize/imported_specs.py",
    ROOT / "evidence/passive_dependencies.py",
    ROOT / "evidence/interaction_links.py",
    ROOT / "evidence/candidates.py",
    ROOT / "evidence/records.py",
)


def _sha256(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def _source_fingerprint() -> str:
    digest = sha256()
    for path in SOURCE_PATHS:
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _write_new(path: Path, value: object) -> str:
    payload = (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode()
    with path.open("xb") as stream:
        stream.write(payload)
    return sha256(payload).hexdigest()


def _candidate_signature(candidate: dict) -> dict:
    return {
        "family": candidate.get("family_hypothesis"),
        "roles": {
            item["role"]: [item["method"].upper(), item["route_template"]]
            for item in candidate.get("operation_roles", [])
        },
    }


def _matches_expected(candidate: dict, label: dict) -> bool:
    signature = _candidate_signature(candidate)
    if signature["family"] != label.get("expected_family"):
        return False
    expected_producer = label.get("producer")
    expected_consumer = label.get("consumer")
    if not isinstance(expected_producer, dict) or not isinstance(expected_consumer, dict):
        return False
    roles = signature["roles"]
    return (
        roles.get("possible_object_create")
        == [expected_producer["method"].upper(), expected_producer["route"]]
        and roles.get("possible_object_read")
        == [expected_consumer["method"].upper(), expected_consumer["route"]]
    )


def _score_case(label: dict, snapshot: dict, snapshot_digest: str, input_digest: str) -> dict:
    artifact, = snapshot.get("artifacts", [])
    candidates = [
        item for item in artifact.get("candidates", [])
        if item.get("family_hypothesis") == label.get("expected_family")
    ]
    matching = [
        item for item in candidates
        if label.get("expected_candidate") and _matches_expected(item, label)
    ]
    expected = bool(label.get("expected_candidate"))
    if expected and matching:
        outcome = "matched"
    elif expected:
        outcome = "missed"
    elif candidates:
        outcome = "false_positive"
    else:
        outcome = "abstained"
    return {
        "case_id": label["case_id"],
        "scenario_class": label["scenario_class"],
        "expected_candidate": expected,
        "outcome": outcome,
        "input_sha256": input_digest,
        "discovery_snapshot_sha256": snapshot_digest,
        "profile_used": snapshot.get("profile_used"),
        "validation_requests_dispatched": snapshot.get("validation_requests_dispatched", 0),
        "normalized_operation_count": artifact.get("operation_count", 0),
        "principal_context_observation_count": artifact.get("diagnostics", {}).get(
            "principal_context_observation_count", 0
        ),
        "candidate_count": len(candidates),
        "candidates": [
            {
                "candidate_id": item["candidate_id"],
                "signature": _candidate_signature(item),
                "reason_codes": item.get("reason_codes", []),
                "status": item.get("status"),
                "validation_eligible": item.get("validation_eligible"),
                "observation_ids": item.get("observation_ids", []),
                "interaction_link_ids": item.get("interaction_link_ids", []),
                "trigger_signals": item.get("trigger_signals", []),
            }
            for item in candidates
        ],
        "interaction_links": [
            {
                "link_id": item["link_id"],
                "producer_operation_id": item["producer_operation_id"],
                "consumer_operation_id": item["consumer_operation_id"],
                "producer_observation_id": item["producer_observation_id"],
                "consumer_observation_id": item["consumer_observation_id"],
                "producer_location": item["producer_location"],
                "consumer_location": item["consumer_location"],
                "capture_order_relation": item["capture_order_relation"],
                "resource_identity_status": item["resource_identity_status"],
            }
            for item in artifact.get("interaction_links", [])
        ],
        "diagnostics": artifact.get("diagnostics", {}),
    }


def run_evaluation(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    case_root: Path = CASE_ROOT,
    ground_truth_path: Path = GROUND_TRUTH_PATH,
) -> dict:
    output_dir = output_dir.expanduser().resolve()
    case_root = case_root.expanduser().resolve()
    ground_truth_path = ground_truth_path.expanduser().resolve()
    if not case_root.is_dir():
        raise ValueError("robustness case directory does not exist")
    inputs = sorted(case_root.glob("*.har"))
    if not inputs:
        raise ValueError("robustness case directory has no HAR files")
    if not ground_truth_path.is_file():
        raise ValueError("robustness ground truth does not exist")

    source_fingerprint = _source_fingerprint()
    output_dir.mkdir(parents=True, exist_ok=False)
    snapshot_dir = output_dir / "discovery"
    snapshot_dir.mkdir()
    frozen = {}
    input_hashes = {}
    snapshot_hashes = {}

    # Freeze every analyzer output before the ground-truth file is opened.
    for path in inputs:
        capture = json.loads(path.read_text(encoding="utf-8"))
        entries = capture.get("log", {}).get("entries", [])
        if not entries or not isinstance(entries[0], dict):
            raise ValueError(f"HAR case has no entries: {path.name}")
        first_url = entries[0].get("request", {}).get("url")
        origin = urlsplit(first_url)
        target_url = f"{origin.scheme}://{origin.netloc}"
        snapshot = analyze_har_inputs([path], target_url)
        snapshot_path = snapshot_dir / f"{path.stem}.json"
        snapshot_hash = _write_new(snapshot_path, snapshot)
        frozen[path.stem] = snapshot
        input_hashes[path.stem] = _sha256(path)
        snapshot_hashes[path.stem] = snapshot_hash

    if _source_fingerprint() != source_fingerprint:
        raise RuntimeError("discovery implementation changed during the evaluation")

    ground_truth_bytes = ground_truth_path.read_bytes()
    ground_truth = json.loads(ground_truth_bytes)
    if (ground_truth.get("schema_version") != 1
            or ground_truth.get("dataset_id") != "profile-free-transfer-robustness-v1"):
        raise ValueError("unsupported robustness ground truth")
    labels = ground_truth.get("cases")
    if not isinstance(labels, list):
        raise ValueError("ground truth cases must be a list")
    label_ids = {item.get("case_id") for item in labels if isinstance(item, dict)}
    if label_ids != set(frozen):
        raise ValueError("ground truth and frozen HAR case IDs do not match")

    cases = [
        _score_case(
            label,
            frozen[label["case_id"]],
            snapshot_hashes[label["case_id"]],
            input_hashes[label["case_id"]],
        )
        for label in labels
    ]
    expected_positive_count = sum(item["expected_candidate"] for item in cases)
    matched_count = sum(item["outcome"] == "matched" for item in cases)
    false_positive_count = sum(item["outcome"] == "false_positive" for item in cases)
    missed_count = sum(item["outcome"] == "missed" for item in cases)
    abstention_count = sum(item["outcome"] == "abstained" for item in cases)
    candidate_count = sum(item["candidate_count"] for item in cases)
    report = {
        "schema_version": 1,
        "evaluation": "profile_free_transfer_robustness_v1",
        "dataset_id": ground_truth["dataset_id"],
        "ground_truth_sha256": sha256(ground_truth_bytes).hexdigest(),
        "source_fingerprint": source_fingerprint,
        "profile_used": False,
        "model_calls": 0,
        "validation_requests_dispatched": 0,
        "cases": cases,
        "metrics": {
            "case_count": len(cases),
            "expected_positive_count": expected_positive_count,
            "relationship_candidates": candidate_count,
            "matched_count": matched_count,
            "false_positive_count": false_positive_count,
            "missed_count": missed_count,
            "abstention_case_count": abstention_count,
            "correct_nonproposal_count": abstention_count,
            "precision": (
                matched_count / candidate_count if candidate_count else None
            ),
            "recall": (
                matched_count / expected_positive_count if expected_positive_count else None
            ),
        },
    }
    report_digest = _write_new(output_dir / "assessment.json", report)
    manifest = {
        "schema_version": 1,
        "evaluation": report["evaluation"],
        "ground_truth_sha256": report["ground_truth_sha256"],
        "source_fingerprint": source_fingerprint,
        "case_input_sha256": input_hashes,
        "frozen_discovery_sha256": snapshot_hashes,
        "assessment_sha256": report_digest,
    }
    _write_new(output_dir / "freeze-manifest.json", manifest)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--case-root", type=Path, default=CASE_ROOT)
    parser.add_argument("--ground-truth", type=Path, default=GROUND_TRUTH_PATH)
    args = parser.parse_args(argv)
    report = run_evaluation(args.output_dir, args.case_root, args.ground_truth)
    print(json.dumps(report["metrics"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
