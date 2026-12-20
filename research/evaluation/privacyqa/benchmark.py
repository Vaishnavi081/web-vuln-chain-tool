"""Offline PrivacyQA test-set comparison. Only questions and policy text enter rank()."""
import csv
import gzip
import hashlib
import io
import json
import os
import sys
from collections import defaultdict
from pathlib import Path
from statistics import mean

from research.evaluation.phase10.benchmark import evaluate
from web_chain_cli import ranking

ROOT = Path(__file__).resolve().parent


def read(name, digest):
    data = gzip.decompress((ROOT / (name+".csv.gz")).read_bytes())
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(name)
    return csv.DictReader(io.StringIO(data.decode("utf-8-sig")), delimiter="\t")


def dataset():
    security = {r["QueryID"] for r in read("test_opp_annotations",
        "4f667d200cd0141c8ac7d265b96eba27b7195d2cb869e4e8b6760b1f5f4b55de")
        if r["datasecurity"] == "1"}
    groups = defaultdict(list)
    for r in read("policy_test_data",
            "3822409246bfc733cdb17bb7bea85a92d906d76dae48763350c3306ee24a924a"):
        groups[r["QueryID"]].append(r)
    if len(groups) != 400 or not security.issubset(groups):
        raise ValueError("Inconsistent query IDs")
    return groups, security


def compare(group):
    ids = [r["SentID"] for r in group]
    texts = [r["Segment"] for r in group]
    if len(set(ids)) != len(group) or len({(r["DocID"],r["Query"]) for r in group}) != 1:
        raise ValueError("Inconsistent candidate pool")
    # Code 4 yields unit gain under the existing Phase 10 evaluator.
    labels = {r["SentID"]:4 for r in group if r["Any_Relevant"] == "Relevant"}
    if not labels:
        return None
    result = {}
    for m in ranking.METHODS:
        scores, _ = ranking.rank(texts, group[0]["Query"], m, ids)
        indices = sorted(range(len(ids)), key=lambda j: (-scores[j], ids[j]))
        result[m] = evaluate([ids[j] for j in indices if scores[j] > 0], labels)
    return result


def summarize(rows):
    return {m:{k:mean(row[m]["metrics"][k] for row in rows)
                for k in rows[0][m]["metrics"]} for m in ranking.METHODS}


def main():
    os.environ["HF_HUB_OFFLINE"] = "1"
    if not (Path(sys.prefix)/"models"/ranking.MODEL.split("/")[-1]).is_dir():
        raise SystemExit("Local model required")
    groups, security = dataset()
    rows = {q:compare(group) for q, group in groups.items()}
    output = {"per_query":rows, "methods":ranking.METHODS}
    lines = ["# PrivacyQA retrieval comparison", "", "See [protocol](README.md) for exclusions and scope."]
    for label, keys in [("All questions", list(groups)), ("Data security", sorted(security))]:
        valid = [rows[q] for q in keys if rows[q]]
        summary = summarize(valid)
        output[label] = dict(summary=summary, excluded=[q for q in keys if not rows[q]], questions=len(keys))
        lines.extend(["",f"## {label} ({len(valid)}/{len(keys)} scored)", "",
                      "|Metric|TF-IDF|BM25|Semantic|Hybrid|","|---|---:|---:|---:|---:|"])
        for key in summary["tfidf"]:
            lines.append("|"+key+"|"+"|".join(f"{s[key]:.5f}" for s in summary.values())+"|")
    (ROOT/"results.json").write_text(json.dumps(output,indent=2)+"\n")
    (ROOT/"comparison.md").write_text("\n".join(lines)+"\n")


if __name__ == "__main__":
    main()
