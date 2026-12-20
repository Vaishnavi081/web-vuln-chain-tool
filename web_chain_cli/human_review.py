"""Review local case packets or saved cited model assessments."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from web_chain_cli.live_evidence import write_report

ACTIONS = {"a": "accept", "r": "reject", "c": "correct", "d": "defer"}
FIELDS = ("hypothesis", "observed", "missing_evidence", "alternative_or_contradiction",
          "evidence_limit", "human_review")


def decide():
    while True:
        answer = input("[a]ccept / [r]eject / [c]orrect / [d]efer (Enter defers): ").strip().lower()
        action = ACTIONS.get(answer or "d", answer)
        if action in ACTIONS.values():
            break
        print("Choose a, r, c or d.")
    correction = None
    if action == "correct":
        while not correction:
            correction = input("Replacement wording (required): ").strip()
    reason = input("Reviewer reason or follow-up (optional): ").strip()
    return dict(action=action, correction=correction, reason=reason)


def review_report(report, digest, reviewer):
    if "review_case" in report:
        from web_chain_cli.case_review import review_case
        return review_case(report, digest, reviewer, decide)
    generation = report.get("generation")
    if not isinstance(generation, dict) or generation.get("status") != "completed":
        raise ValueError("Expected a completed assessment report")
    items = generation.get("assessments")
    if not isinstance(items, list) or not items:
        raise ValueError("No hypotheses to review. Supply a retrieve --assess report.")
    hits = {}
    for hit in report.get("hits", []):
        if hit["citation"] in hits:
            raise ValueError("Duplicate citation")
        hits[hit["citation"]] = hit["document"]
    for item in items:
        if not item["hypothesis"] or not item["citations"] or any(ref not in hits for ref in item["citations"]):
            raise ValueError("Missing hypothesis or unresolved citation")
    history = report.setdefault("review_rounds", [])
    if not isinstance(history, list):
        raise ValueError("Invalid review history")
    previous = {d["id"]: d["action"] for entry in history for d in entry["decisions"]}
    decisions = []
    interrupted = False
    print("Question:", report.get("query", ""))
    for index, item in enumerate(items, 1):
        key = f"H{index}"
        if previous.get(key, "defer") != "defer":
            continue
        print(f"\n{key} of {len(items)} | Model: {item.get('model_decision', item['decision'])} | CLI: {item['decision']}")
        for field in FIELDS:
            if item.get(field):
                print(field.replace("_", " ").capitalize(), item[field], sep=": ")
        for ref in item["citations"]:
            print(ref, hits[ref])
        try:
            decision = decide()
        except (EOFError, KeyboardInterrupt):
            interrupted = True
            print("\nSaving completed decisions. Remaining assessments are pending.")
            break
        decisions.append(dict(id=key, pointer=f"/generation/assessments/{index - 1}", **decision))
    if not decisions and not interrupted:
        raise ValueError("No deferred or pending assessments remain")
    history.append(dict(reviewer=reviewer, input_sha256=digest, recorded_at=datetime.now(timezone.utc).isoformat(),
                        interrupted=interrupted, decisions=decisions))
    previous.update({d["id"]: d["action"] for d in decisions})
    report["review_counts"] = dict(Counter(previous.get(f"H{i}", "pending") for i in range(1, len(items)+1)))
    return interrupted


def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain review", description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--reviewer", default="anonymous", help="Reviewer label for this round")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.output.exists():
            parser.error("Choose a new output path")
        raw = args.report.read_bytes()
        report = json.loads(raw.decode("utf-8-sig"))
        interrupted = review_report(report, hashlib.sha256(raw).hexdigest(), args.reviewer)
        write_report(args.output, report)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.error(str(exc))
    print("Decisions:", report["review_counts"], "Report:", args.output)
    return int(interrupted)
