"""Join a live run's ledger entries with its in-memory report for counts."""
import json
from collections import Counter
from pathlib import Path


def summarize_review_ledger(path, run_id, hypotheses, proposals):
    """Count joined decisions; this does not calculate accuracy without labels."""
    ids = {h.human_review.get("hypothesis_id") for h in hypotheses
           if isinstance(h.human_review, dict) and h.human_review.get("hypothesis_id")}
    ids.update(p.get("proposal_id") for p in proposals if p.get("proposal_id"))
    counts = {"hypothesis": Counter(), "validation_step": Counter(), "final_outcome": Counter(),
              "finding_first_proposal": Counter()}
    unmatched = 0
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("run_id") != run_id:
            continue
        if row.get("hypothesis_id") not in ids:
            unmatched += 1
            continue
        kind = row.get("kind")
        if kind in counts:
            counts[kind][str(row.get("action") or "unknown")] += 1
    observations = Counter()
    decisions = Counter()
    for hypothesis in hypotheses:
        for event in hypothesis.evidence:
            if isinstance(event, dict) and type(event.get("ok")) is bool:
                observations["passed" if event["ok"] else "failed"] += 1
        for event in hypothesis.react_trace:
            if isinstance(event, dict) and event.get("decision"):
                decisions[str(event["decision"])] += 1
    return {"joined": {key: dict(value) for key, value in counts.items()},
            "observation_events": dict(observations), "continuation_decisions": dict(decisions),
            "unmatched_events": unmatched,
            "accuracy": None, "accuracy_reason": "Independent ground-truth labels are required."}
