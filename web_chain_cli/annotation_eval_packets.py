"""Audit previously saved packet assessments and their completed pilot reviews."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from .annotation_eval import _load, _text, digest, evaluate


LABELS = ("enables", "preconditions", "amplifies", "co_occurs", "contradicts", "unknown")


def _legacy_hash(value):
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def evaluate_packet_reports(reports):
    """Consume existing reviews; never infer a label from rejection or prose reasons."""
    evidence = {"schema_version": 1, "dataset_id": "saved-packet-pilot",
                "kind": "recorded", "fields": {"relationship": list(LABELS[:-1])}, "records": []}
    reviews = {"schema_version": 1, "dataset_id": evidence["dataset_id"], "records": []}
    predictions = {"schema_version": 1, "dataset_id": evidence["dataset_id"], "records": []}
    provenance = []
    configurations = set()
    packet_hashes = set()
    for record_id, report in reports:
        if not isinstance(report, dict) or report.get("mode") != "packet_assessment":
            raise ValueError("Expected saved packet_assessment reports")
        packet, case, answer = report.get("context"), report.get("review_case"), report.get("assessment")
        if (not isinstance(packet, dict) or set(packet) != {"F1", "F2", "E1"}
                or any(not _text(value) for value in packet.values())
                or report.get("packet_sha256") != _legacy_hash(packet)):
            raise ValueError("Packet content does not match its saved hash")
        if report["packet_sha256"] in packet_hashes:
            raise ValueError("Duplicate packet content would double-count the same evidence")
        packet_hashes.add(report["packet_sha256"])
        if (not isinstance(answer, dict) or answer.get("relationship") not in LABELS
                or not _text(answer.get("reasoning")) or not isinstance(case, dict)
                or case.get("source") != "packet_assessment"
                or case.get("evidence") != {"E1": packet["E1"], "E2": packet["F1"], "E3": packet["F2"]}):
            raise ValueError("Assessment and reviewed case do not describe the same packet")
        findings, hypotheses = case.get("findings"), case.get("hypotheses")
        if (not isinstance(findings, list) or len(findings) != 2
                or any(not isinstance(row, dict) for row in findings)
                or [(row.get("id"), row.get("claim")) for row in findings] != [("F1", packet["F1"]), ("F2", packet["F2"])]
                or not isinstance(hypotheses, list) or len(hypotheses) != 1
                or not isinstance(hypotheses[0], dict) or hypotheses[0].get("id") != "H1"
                or hypotheses[0].get("claim") != answer["relationship"] + ": " + answer["reasoning"]):
            raise ValueError("Assessment is not bound to the reviewed claim")
        history = report.get("review_rounds")
        if not isinstance(history, list):
            raise ValueError("Expected review_rounds list")
        latest = {}
        case_hash = _legacy_hash(case)
        pointers = {"F1": "/review_case/findings/0", "F2": "/review_case/findings/1",
                    "H1": "/review_case/hypotheses/0"}
        for entry in history:
            if (not isinstance(entry, dict) or entry.get("case_sha256") != case_hash
                    or entry.get("interrupted") is not False or not _text(entry.get("reviewer"))
                    or "simulated" in entry["reviewer"].casefold()
                    or not isinstance(entry.get("decisions"), list)):
                raise ValueError("Review must be completed, hash-bound and not simulated")
            seen = set()
            for decision in entry["decisions"]:
                if (not isinstance(decision, dict) or not isinstance(decision.get("id"), str)
                        or decision["id"] not in pointers or decision["id"] in seen
                        or decision.get("pointer") != pointers[decision["id"]]
                        or decision.get("action") not in ("accept", "reject", "correct", "defer")):
                    raise ValueError("Invalid or duplicate review decision")
                seen.add(decision["id"])
                latest[decision["id"]] = {**decision, "reviewer": entry["reviewer"]}
        evidence["records"].append({"record_id": record_id, "evidence": packet,
                                    "required_citations": {"relationship": ["F1", "F2", "E1"]}})
        predicted = None if answer["relationship"] == "unknown" else answer["relationship"]
        predictions["records"].append({"record_id": record_id, "fields": {"relationship": {
            "value": predicted, "citations": answer.get("citations")}}})
        decision = latest.get("H1", {})
        expected = None
        label_available = False
        premises_accepted = all(latest.get(key, {}).get("action") == "accept" for key in ("F1", "F2"))
        if premises_accepted and decision.get("action") == "accept":
            expected, label_available = predicted, True
        elif premises_accepted and decision.get("action") == "correct":
            correction = decision.get("correction")
            match = re.match(r"^(" + "|".join(LABELS) + r")(?:[.:](?:\s|$)|$)", correction or "") if isinstance(correction, str) else None
            if match is None:
                raise ValueError("Correction must start with an explicit relationship label")
            expected, label_available = (None if match[1] == "unknown" else match[1]), True
        if label_available:
            reviews["records"].append({"record_id": record_id, "status": "reviewed",
                "reviewer": decision["reviewer"], "reviewer_kind": "human",
                "independent": False, "blinded": False,
                "fields": {"relationship": {"value": expected,
                    "citations": [{"id": key, "quote": value} for key, value in packet.items()]}}})
        else:
            reviews["records"].append({"record_id": record_id, "status": "deferred"})
        model, prompt = report.get("model"), report.get("prompt_sha256")
        if not _text(model) or not isinstance(prompt, str) or re.fullmatch(r"[0-9a-f]{64}", prompt) is None:
            raise ValueError("Saved model and prompt provenance are required")
        configurations.add((model, prompt))
        provenance.append({"record_id": record_id, "report_sha256": digest(report),
                           "packet_sha256": report["packet_sha256"], "case_sha256": case_hash,
                           "decision": decision.get("action"), "reviewer": decision.get("reviewer")})
    if len(configurations) != 1:
        raise ValueError("Supply at least one report with the same model and prompt version")
    model, prompt = configurations.pop()
    reviews["evidence_sha256"] = predictions["evidence_sha256"] = digest(evidence)
    predictions["run"] = {"kind": "model", "model": model, "prompt_sha256": prompt}
    result = evaluate(evidence, reviews, predictions)
    result["source_reports"] = provenance
    result["annotation_scope"] = "saved_evidence_support_labels_only"
    result["review_basis"] = "Pilot decisions on visible model answers. Reference citations identify the entire packet."
    result["unknown_handling"] = "An explicit unknown prediction counts as an abstention."
    result["new_model_calls"] = 0
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", nargs="+", type=Path, required=True)
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = evaluate_packet_reports([(path.stem, _load(path)) for path in args.reports])
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, allow_nan=False)
            handle.write("\n")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps({"status": result["status"], "scope": result["evaluation_scope"],
                      "review_basis": result["review_basis"],
                      "threshold_evaluation": result["threshold_evaluation"],
                      "coverage": result["coverage"], "metrics": result["metrics"],
                      "output": str(args.output)}))
    return 0 if result["status"] == "scored" else 1


if __name__ == "__main__":
    raise SystemExit(main())
