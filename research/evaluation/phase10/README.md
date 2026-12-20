# Phase 10 — Offline retrieval benchmark

Run from the repository root with the project's semantic extra installed and the local encoder at .venv/models/potion-base-8M.

    HF_HUB_OFFLINE=1 .venv/bin/python -m research.evaluation.phase10.benchmark
    .venv/bin/python -m pytest -q tests/test_phase10.py tests/test_retrieve.py

The first command replaces results.json here. It needs no Groq key. The archive is the [University of Glasgow Cranfield collection](https://ir.dcs.gla.ac.uk/resources/test_collections/cran/cran.tar.gz). See also the [collection description](https://ir-datasets.com/cranfield.html). The runner checks its SHA-256 before reading members in memory. The output includes local encoder file hashes, macro means, per-question scores, top ten scored IDs and the first relevant rank.

## Protocol

- Independent of the project development packets and prompts. This is a general English scientific retrieval benchmark. Encoder pretraining overlap is unknown. No tuning, human review or generation during scoring.
- All 225 questions and all 1,400 document slots. Use .W text only with whitespace collapsed. Match judgments by sequential question position, since .I identifiers skip numbers. Slots 471 and 995 are empty. The positive judgment for 995 on query 125 remains in the denominator.
- Call the same web_chain_cli.ranking.rank for each arm. TF-IDF cosine, BM25, local Model2Vec cosine and reciprocal rank fusion over BM25 and semantic with constant 60. Same positive-score filter and string ID tie-break as CLI retrieval. Labels never enter ranking.
- Scoring convention for this experiment follows cranqrel.readme for codes 1 through 4, from complete answer to minimum interest. Count all four as relevant for binary metrics, using linear gains 4, 3, 2, 1 for graded metrics. The archive does not define -1. Remove this one document per question after ranking and before computing ranks. Unjudged documents score zero. Results depend on this convention.
- Average across queries with equal weight. P@K divides hits by K even for short lists. R@K divides by all known relevant items. MRR averages the reciprocal of the first relevant rank over the full positive-score list, using zero for no hit. nDCG@K divides the sum of gains discounted by log2(rank + 1) by the ideal sum at K. No significance or equivalence claim.

Regenerate the [comparison table](comparison.md) after scoring with `python -m research.evaluation.phase10.report`.
