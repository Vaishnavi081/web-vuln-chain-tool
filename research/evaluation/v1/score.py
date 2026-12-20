"""Score completed reviews locally, retaining missing or invalid outcomes."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def score(directory):
    key = json.loads((ROOT / "scoring/key.json").read_text())
    counts = Counter()
    pairs = []
    for pair in key:
        outcomes = []
        for case, label in pair["cases"].items():
            raw = (ROOT / "packets" / (case + ".json")).read_bytes()
            if hashlib.sha256(raw).hexdigest() != label["sha256"]:
                raise ValueError(f"Packet changed: {case}")
            path = directory / (case + ".json")
            decision = "missing"
            if path.exists():
                try:
                    report = json.loads(path.read_text())
                    answer = report["review"]
                    quote = answer["e1_quote"]
                    packet = json.loads(raw)
                    if (report["context"] != packet or not isinstance(quote, str)
                            or not quote.strip() or quote not in packet["E1"]
                            or answer["decision"] not in ("flag", "abstain")):
                        raise ValueError("Invalid review")
                    decision = answer["decision"]
                except (ValueError, KeyError, TypeError):
                    decision = "invalid"
            expected = label["expected"]
            counts[f"{expected}_as_{decision}"] += 1
            outcomes.append(dict(case=case, expected=expected, observed=decision))
        pairs.append(dict(incident=pair["incident"], outcomes=outcomes,
                          correct=all(row["expected"] == row["observed"] for row in outcomes)))
    return dict(counts=dict(counts), pairs_correct=sum(p["correct"] for p in pairs),
                pairs_total=len(pairs), pairs=pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error("Supply a review output directory")
    print(json.dumps(score(args.directory), indent=2))
