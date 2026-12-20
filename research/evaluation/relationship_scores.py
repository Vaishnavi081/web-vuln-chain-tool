"""Score adjudicated packet predictions, with incidents as reporting groups."""
import argparse
from collections import defaultdict
import json
from pathlib import Path

CHAIN = {"enables", "preconditions", "amplifies"}
CLASSES = CHAIN | {"co_occurs", "contradicts", "unknown"}
VARIANTS = ("explicit_dependency", "cooccurrence_only", "insufficient_bridge",
            "scoped_unrelated_control")


def rate(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "value": numerator / denominator if denominator else None}


def score(rows):
    groups = defaultdict(dict)
    for row in rows:
        incident, variant = row["incident_id"], row["variant"]
        if (not isinstance(incident, str) or not incident.strip()
                or variant not in VARIANTS
                or row["expected"] not in CLASSES or row["predicted"] not in CLASSES
                or variant in groups[incident]):
            raise ValueError("Invalid class, variant, incident, or duplicate incident/variant")
        groups[incident][variant] = row
    dependencies = [r for r in rows if r["variant"] == "explicit_dependency"]
    negatives = [r for r in rows if r["expected"] not in CHAIN]
    partial = [r for r in rows if r["variant"] == "insufficient_bridge"
               and r["expected"] == "unknown"]
    vectors = {incident: {v: (items[v]["expected"] == items[v]["predicted"]
                             if v in items else None) for v in VARIANTS}
               for incident, items in groups.items()}
    complete = [g for g in groups.values() if set(g) == set(VARIANTS)]
    def passes_constraint(group, field):
        return (group[VARIANTS[0]][field] in CHAIN
                and all(group[variant][field] not in CHAIN for variant in VARIANTS[1:]))

    same_pair_complete = [
        g for g in complete
        if all(isinstance(r.get("pair_id"), str) and r["pair_id"].strip()
               for r in g.values())
        and len({r["pair_id"] for r in g.values()}) == 1
    ]
    constrained_predictions = [g for g in same_pair_complete
                               if passes_constraint(g, "predicted")]
    constrained_hits = sum(passes_constraint(g, "expected") for g in constrained_predictions)
    return {
        "packet_n": len(rows), "incident_n": len(groups),
        "dependency_class_accuracy": rate(sum(r["predicted"] == r["expected"]
                                               for r in dependencies), len(dependencies)),
        "negative_variant_fp_rate": {
            variant: rate(sum(r["predicted"] in CHAIN for r in negatives
                              if r["variant"] == variant),
                          sum(r["variant"] == variant for r in negatives))
            for variant in VARIANTS[1:]},
        "insufficient_bridge_abstention": rate(sum(r["predicted"] == "unknown"
                                                   for r in partial), len(partial)),
        "complete_incident_accuracy": rate(sum(all(r["expected"] == r["predicted"]
                                                    for r in g.values()) for g in complete),
                                           len(complete)),
        "per_incident_correctness": vectors,
        "specificity_constrained": {
            "complete_incident_n": len(same_pair_complete),
            "group_contract": "same_incident_and_same_pair_id",
            "precision": rate(constrained_hits, len(constrained_predictions)),
            "success_rate_on_positive_incidents": rate(
                constrained_hits, sum(passes_constraint(g, "expected") for g in same_pair_complete)),
        },
        "over_claims": sum(r["predicted"] in CHAIN for r in negatives),
    }


def compare(rows):
    return {"model": score(rows), "always_enables": score([
        dict(row, predicted="enables") for row in rows])}


def main():
    parser = argparse.ArgumentParser(description="Score frozen packet labels locally")
    parser.add_argument("input", type=Path, help="JSON array of incident_id, variant, expected, predicted")
    args = parser.parse_args()
    print(json.dumps(compare(json.loads(args.input.read_text())), indent=2))


if __name__ == "__main__":
    main()
