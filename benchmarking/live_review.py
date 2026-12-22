"""Join a live run's ledger entries with its in-memory report for counts."""
import json
from collections import Counter
from itertools import combinations
from pathlib import Path


def compute_inter_reviewer_agreement(path, run_id=None):
    """Compute pairwise agreement and two-rater Cohen's kappa across ledger rows.

    Only rows carrying a non-empty ``reviewer`` string participate. When fewer
    than two reviewers share an item key ``(kind, hypothesis_id, step_index)``,
    agreement metrics remain ``None`` with an explicit reason.
    """
    ledger_path = Path(path)
    if not ledger_path.exists():
        return {"reviewers": [], "shared_items": 0, "pairwise_comparisons": 0,
                "pairwise_agreements": 0, "pairwise_agreement_rate": None,
                "cohens_kappa": None, "reason": "Ledger file not found."}
    by_item = {}
    reviewers = set()
    for line in ledger_path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if not isinstance(row, dict):
            continue
        if run_id is not None and row.get("run_id") != run_id:
            continue
        reviewer = row.get("reviewer")
        if not isinstance(reviewer, str) or not reviewer.strip():
            continue
        reviewer = reviewer.strip()
        kind = row.get("kind")
        hypothesis_id = row.get("hypothesis_id")
        action = row.get("action")
        if not kind or not hypothesis_id or not action:
            continue
        step_index = row.get("step_index")
        reviewers.add(reviewer)
        key = (str(kind), str(hypothesis_id), step_index)
        by_item.setdefault(key, {})[reviewer] = str(action)
    shared = [ratings for ratings in by_item.values() if len(ratings) >= 2]
    if len(reviewers) < 2 or not shared:
        return {"reviewers": sorted(reviewers), "shared_items": 0,
                "pairwise_comparisons": 0, "pairwise_agreements": 0,
                "pairwise_agreement_rate": None, "cohens_kappa": None,
                "reason": "At least two distinct reviewers must assess a shared item."}
    comparisons = 0
    agreements = 0
    for ratings in shared:
        for left, right in combinations(sorted(ratings), 2):
            comparisons += 1
            if ratings[left] == ratings[right]:
                agreements += 1
    agreement_rate = round(agreements / comparisons, 4) if comparisons else None
    cohens_kappa = None
    reason = None
    if len(reviewers) == 2:
        first, second = sorted(reviewers)
        paired = [(r[first], r[second]) for r in shared if first in r and second in r]
        if paired:
            n = len(paired)
            p_o = sum(1 for a, b in paired if a == b) / n
            counts_first = Counter(a for a, _ in paired)
            counts_second = Counter(b for _, b in paired)
            labels = set(counts_first) | set(counts_second)
            p_e = sum((counts_first[label] / n) * (counts_second[label] / n) for label in labels)
            if p_e < 1.0:
                cohens_kappa = round((p_o - p_e) / (1.0 - p_e), 4)
            else:
                reason = "Cohen's kappa is undefined when expected chance agreement is 1.0."
    else:
        reason = "Cohen's kappa is reported only for exactly two reviewers."
    result = {"reviewers": sorted(reviewers), "shared_items": len(shared),
              "pairwise_comparisons": comparisons, "pairwise_agreements": agreements,
              "pairwise_agreement_rate": agreement_rate, "cohens_kappa": cohens_kappa}
    if reason is not None:
        result["reason"] = reason
    return result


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
            "inter_reviewer_agreement": compute_inter_reviewer_agreement(path, run_id=run_id),
            "accuracy": None, "accuracy_reason": "Independent ground-truth labels are required."}
