# Offline candidate ranking evaluation

`benchmarking.chain_ranking_eval` scores a saved ordered candidate list against
an explicit label file. The evaluator accepts any dataset ID and path IDs. It
does not embed chain classes, fixture names, target names, or expected paths.
The ranked artifact is bound to its labels by SHA-256.

## Label format

Create one JSON label file per saved ranking:

```json
{
  "schema_version": 1,
  "dataset_id": "replace-with-a-stable-dataset-id",
  "ranking_sha256": "replace-with-the-SHA-256-of-the-ranking-file",
  "judgments": [
    {"path": ["finding-a", "finding-b"], "relevant": true, "source": "blind-review"},
    {"path": ["finding-c", "finding-d"], "relevant": false, "source": "blind-review"}
  ]
}
```

Each judgment describes one ordered path. IDs must match the ranked artifact
exactly. Paths can be judged even when they are absent from the returned list;
these labels contribute to known-positive recall. `source` records label
provenance, such as blind review or post-hoc fixture annotation. Do not label
unreviewed paths as irrelevant.

Get the digest from the exact saved ranking bytes:

```bash
shasum -a 256 reports/candidate-chains.json
```

Run the evaluator with one or more requested cutoffs:

```bash
python -m benchmarking.chain_ranking_eval \
  reports/candidate-chains.json \
  reports/candidate-chain-labels.json \
  --k 1 --k 5 --k 10 \
  -o reports/candidate-chain-ranking-evaluation.json
```

For blinded judgments that are later analyzed by candidate metadata, pass each
metadata field as a separate stratum:

```bash
python -m benchmarking.chain_ranking_eval \
  reports/candidate-chains.json \
  reports/candidate-chain-labels.json \
  --k 1 --k 5 --stratify-by review_tier --stratify-by partial \
  -o reports/candidate-chain-ranking-evaluation.json
```

The evaluator does not assign or expose labels to annotators. Prepare a blind
annotation file containing candidate paths and neutral IDs only, collect
judgments, then analyze the saved ranking with metadata attached. Each
stratum's precision@K uses the first K candidates within that group. Precision
is null if any row in that group prefix is unjudged.

The input defaults to the `chains` list, with each row's `path` and
`ranking_score` fields. Use `--results-key`, `--path-key`, or `--score-field`
when evaluating another saved result schema.

## Interpretation

The output records candidate and judgment counts, positives absent from the
ranking, label sources, top-1 relevance, and score tie sizes. Precision at K is
reported only when every candidate in that returned prefix is judged; otherwise
it is null. Known-positive recall at K uses the positive paths present in the
label file and does not estimate positives that annotators did not identify.
Scores are reported as ties and remain ranking priors, not probabilities.
Optional strata use arbitrary ranking row fields; no tier or partial-citation
semantics are built into the evaluator.

The current two positive-control replay records each contain one known path and
no negative or competing candidate labels. They can document positive replay
hits, but cannot produce a discriminating precision estimate. The saved 2,844
path graph output also has no independent path judgments. Add blinded labels
for a candidate sample before using this evaluator to compare ranking quality.
