"""Content-free evidence and confidence diagnostics. Never changes run decisions."""

from collections import Counter
from validation.evidence import evidence_assessment


def response(event):
    code = event.get("status_code")
    return type(code) is int and 100 <= code <= 599


def grade(events, status=None):
    if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
        raise ValueError("Invalid evidence list")
    for e in events:
        if "confirmation_ok" in e and type(e["confirmation_ok"]) is not bool:
            raise ValueError("Invalid assertion result")
    return evidence_assessment(events, status=status)["grade"]


def audit(hypotheses):
    counts = Counter()
    unsupported = 0
    for h in hypotheses:
        # Use the same corroboration requirement as reports and offline review.
        level = evidence_assessment(h.evidence, status=h.status)["grade"]
        counts[level] += 1
        unsupported += h.status == "confirmed" and level != "E2"
    return {"grades": {key: counts[key] for key in ("E0", "E1", "E2")},
            "not_assessable": counts["NA"],
            "confirmations_needing_review": unsupported}


def calibration(records, labels):
    """One maximum proposal score per labelled family, including failed proposals."""
    scores = {}
    proposed = set()
    for record in records:
        family = record["chain_type"]
        score = record.get("confidence")
        if score is not None and (type(score) not in (int, float) or not 0 <= score <= 1):
            raise ValueError("Confidence must be a number from zero to one")
        if family in labels:
            proposed.add(family)
            if score is not None:
                scores[family] = max(scores.get(family, 0), score)
    bins = {}
    errors = []
    for family, score in scores.items():
        actual = labels[family]
        errors.append((score - actual) ** 2)
        key = "low" if score < .5 else "medium" if score < .8 else "high"
        bucket = bins.setdefault(key, {"count": 0, "present": 0, "absent": 0, "score_sum": 0})
        bucket["count"] += 1
        bucket["present" if actual else "absent"] += 1
        bucket["score_sum"] += score
    for bucket in bins.values():
        bucket["mean_confidence"] = round(bucket.pop("score_sum") / bucket["count"], 4)
        bucket["observed_fraction"] = round(bucket["present"] / bucket["count"], 4)
    return {"scored_families": len(scores), "missing_scores": len(proposed - scores.keys()),
            "brier_score": round(sum(errors) / len(errors), 6) if errors else None,
            "bins": bins}
