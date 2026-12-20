"""Render the saved run with descriptive paired bootstrap intervals."""
import json
from pathlib import Path
import numpy as np


def render(data):
    rows = list(data["per_query"].values())
    rng = np.random.default_rng(10)
    draws = rng.integers(len(rows), size=(10000, len(rows)))
    methods = list(data["summary"])
    lines = ["# Cranfield retrieval results", "",
             f"{len(rows)} questions. [Protocol and limitations](README.md).", "",
             "| Metric | " + " | ".join(methods) + " | Hybrid minus BM25 (95% interval) |",
             "|---|" + "---:|" * (len(methods)+1)]
    for key in data["summary"]["tfidf"]:
        diff = np.array([r["hybrid"]["metrics"][key] - r["bm25"]["metrics"][key] for r in rows])
        lo, hi = np.quantile(diff[draws].mean(axis=1), [.025, .975])
        cells = [f'{data["summary"][m][key]:.5f}' for m in methods]
        lines.append("| " + " | ".join([key, *cells, f"{diff.mean():+.5f} [{lo:+.5f}, {hi:+.5f}]"]) + " |")
    lines.extend(["", "Intervals use 10,000 paired question bootstrap samples with seed 10. "
                  "They assume independent questions and are descriptive, without multiple comparison adjustment."])
    return "\n".join(lines)+"\n"


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    (root/"comparison.md").write_text(render(json.loads((root/"results.json").read_text())))
