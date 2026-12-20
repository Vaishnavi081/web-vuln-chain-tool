"""Score phase 7 locally, after inference."""
import argparse
import json
from pathlib import Path

from .score import score
from .phase7 import METHODS


def metrics(result):
    counts = result["counts"]
    tp, fp, fn, tn = (counts.get(k, 0) for k in
                      ("flag_as_flag", "abstain_as_flag", "flag_as_abstain", "abstain_as_abstain"))
    valid = tp + fp + fn + tn
    total = sum(counts.values())
    def ratio(x, y):
        return x / y if y and valid == total else None

    errors = [dict(incident=p["incident"], **row) for p in result["pairs"]
              for row in p["outcomes"] if row["observed"] != row["expected"]]
    return dict(valid=valid, total=total, tp=tp, fp=fp, fn=fn, tn=tn,
                precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                f1=ratio(2*tp, 2*tp+fp+fn), pairs_correct=result["pairs_correct"],
                errors=errors, pairs=result["pairs"])


def compare(directory):
    protocol = json.loads((directory / "protocol.json").read_text())
    selections = {}
    for method, name, context, notes in protocol["tasks"]:
        path = directory / method / name
        selections.setdefault(name, {})[method] = [n["index"] for n in notes]
        if path.exists():
            record = json.loads(path.read_text())
            for key, expected in dict(model=protocol["model"], method=method,
                                      context=context, retrieved=notes).items():
                if record.get(key) != expected:
                    raise ValueError(f"Protocol mismatch in {path}: {key}")
    if len(selections) != 12 or any(set(x) != set(METHODS) for x in selections.values()):
        raise ValueError("Incomplete experiment protocol")
    return dict(results={m: metrics(score(directory / m)) for m in METHODS},
                retrieval=selections)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.directory), indent=2))
