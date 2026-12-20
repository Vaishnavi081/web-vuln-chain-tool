"""Run from the project root using python -m research.experiments.swagger-retrieval.compare."""
import hashlib
import json
from pathlib import Path
from statistics import mean

from web_chain_cli.ranking import METHODS
from web_chain_cli.retrieve import retrieve


def main():
    folder = Path(__file__).resolve().parent
    raw = (folder.parents[2] / "reports/scans/swagger-raw-evidence-v1.json").read_bytes()
    inventory = json.loads(raw)
    labels = json.loads((folder / "labels.json").read_text())
    pointers = [record["pointer"] for record in inventory["records"]]
    assert len(set(pointers)) == len(pointers)
    results = dict(sha256=hashlib.sha256(raw).hexdigest(), methods={})
    for method in METHODS:
        rows = []
        for query, expected in labels:
            assert set(expected) <= set(pointers)
            hits = retrieve(inventory, query, 5, method)["hits"]
            found = [hit["pointer"] for hit in hits]
            ranks = [found.index(key) + 1 for key in expected if key in found]
            rows.append(dict(query=query, relevant=expected, top5=found,
                             scores=[hit["score"] for hit in hits],
                             hit1=int(1 in ranks), rr5=1/min(ranks) if ranks else 0,
                             recall3=sum(r <= 3 for r in ranks)/len(expected),
                             recall5=len(ranks)/len(expected)))
        metrics = {}
        for group, subset in [("all", rows), ("literal", rows[:8]), ("paraphrase", rows[8:])]:
            metrics[group] = {key: round(mean(r[key] for r in subset), 4)
                              for key in ("hit1", "rr5", "recall3", "recall5")}
        print(method, metrics, rows[0]["top5"], flush=True)
        results["methods"][method] = dict(metrics=metrics, queries=rows)
    (folder / "results.json").write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
