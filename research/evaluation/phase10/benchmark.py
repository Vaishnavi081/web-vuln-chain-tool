"""Local Cranfield ranking comparison. No generation or provider clients."""
import hashlib
import json
import math
import os
import re
import sys
import tarfile
from pathlib import Path
from statistics import mean

from web_chain_cli import ranking

ROOT = Path(__file__).resolve().parent
SHA = "8c48a8412e4a7e6e0dd5af99c959f8d75fdf88135602adc1a56aa22770652d64"
CUTS = (1, 3, 5, 10)


def dataset():
    archive = ROOT / "cran.tar.gz"
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA:
        raise ValueError("Cranfield archive checksum mismatch")
    with tarfile.open(archive) as tar:
        def read(name):
            return tar.extractfile(name).read().decode("latin1").replace("\r", "")

        def records(name):
            for part in re.split(r"(?m)^\.I +", read(name))[1:]:
                key, body = part.split("\n", 1)
                abstract = body.split(".W\n", 1)[1].replace("\n.W\n", " ")
                yield key.strip(), " ".join(abstract.split())

        docs = dict(records("cran.all.1400"))
        # The qrels use one-based question position, not the sparse .I numbers.
        queries = {str(i): q for i, (_, q) in enumerate(records("cran.qry"), 1)}
        labels = {q: {} for q in queries}
        for line in read("cranqrel").splitlines():
            q, d, code = line.split()
            if d not in docs or d in labels[q] or int(code) not in {-1,1,2,3,4}:
                raise ValueError(line)
            labels[q][d] = int(code)
    if len(docs) != 1400 or len(queries) != 225 or {d for d in docs if not docs[d]} != {"471", "995"}:
        raise ValueError("Unexpected collection")
    return docs, queries, labels


def evaluate(order, labels):
    # Ignore undocumented -1 judgments. Smaller positive codes mean higher relevance.
    order = [d for d in order if labels.get(d) != -1]
    gains = {d: 5-code for d, code in labels.items() if code > 0}
    if not gains or len(set(order)) != len(order):
        raise ValueError("Need positive judgments and unique ranked documents")
    ideal = sorted(gains.values(), reverse=True)
    def dcg(values):
        return sum(g / math.log2(i+2) for i, g in enumerate(values))
    first = next((i for i,d in enumerate(order, 1) if d in gains), None)
    metrics = {"MRR": 1/first if first else 0}
    for k in CUTS:
        values = [gains.get(d, 0) for d in order[:k]]
        hits = sum(v > 0 for v in values)
        metrics[f"P@{k}"] = hits / k
        metrics[f"R@{k}"] = hits / len(gains)
        metrics[f"nDCG@{k}"] = dcg(values) / dcg(ideal[:k])
    return dict(metrics=metrics, first_relevant=first, top10=order[:10])


def main():
    os.environ["HF_HUB_OFFLINE"] = "1"
    local = Path(sys.prefix) / "models" / ranking.MODEL.split("/")[-1]
    if not local.is_dir():
        raise SystemExit(f"Local encoder required: {local}")
    docs, queries, labels = dataset()
    ids, texts = list(docs), list(docs.values())
    rows = {}
    for i, (qid, query) in enumerate(queries.items(), 1):
        rows[qid] = {}
        for method in ranking.METHODS:
            scores, _ = ranking.rank(texts, query, method, ids)
            indices = sorted(range(len(ids)), key=lambda j: (-scores[j], ids[j]))
            order = [ids[j] for j in indices if scores[j] > 0]
            rows[qid][method] = evaluate(order, labels[qid])
        if i % 25 == 0:
            print(i, flush=True)
    summary = {m: {k: mean(row[m]["metrics"][k] for row in rows.values())
                   for k in rows["1"][m]["metrics"]} for m in ranking.METHODS}
    output = dict(archive_sha256=SHA, documents=len(ids), queries=len(rows), methods=ranking.METHODS,
                  encoder_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                  for p in local.iterdir() if p.is_file()},
                  summary=summary, per_query=rows)
    print(json.dumps(summary, indent=2))
    (ROOT / "results.json").write_text(json.dumps(output, indent=2)+"\n")


if __name__ == "__main__":
    main()
