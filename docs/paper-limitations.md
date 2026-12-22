# Limitations and future work

The evaluation evidence is small and development-oriented. Several negative
observations have denominator one, the fresh Django candidate has no qualifying
citation-valid assessment, and human adjudication is deferred. The single-
authority review design provides no inter-rater agreement estimate. Zero
eligible same-pair four-variant groups were established, so specificity-
constrained precision is not computable for the acquired corpus.

The scope includes web-facing appliances when their findings are HTTP-triggered
web-application classes; deployment model is not itself an exclusion. The CISA/
FBI AA25-022A advisory is development-only because it was named and quoted
before packet extraction. No held-out web-application source exists in this
round; future held-out work requires a source not discussed before first
screening. AA25-022A still requires a local snapshot, hash, offsets,
memorization diagnostic, packet assessment, and human adjudication as a
development observation.

Citation non-compliance is reported for the observed Django attempts on one
packet revision; it is not a model-wide failure rate. The LastPass over-claim,
Swagger authorization inflation, ffuf exposure inflation, duplicate-edge
correction, and local fixture `0 → 2 → 0` correction are engineering and
diagnostic records, not independent benchmark measurements.

The graph's capability matcher is implemented and tested, but the corrected
saved scan contains no reviewed capability annotations and therefore produces
zero capability-transfer edges. Its terminal goal check remains class-based.
A known-ground-truth chain fixture is required before claiming that a candidate
path matches a real chain. The next study should annotate one small labelled
fixture, define its terminal goal capability first, preserve static input hashes,
and compare the resulting candidate paths against the published chain label.

Future work should add that case study, expand the source corpus with
independent controls, assign a human adjudicator, add capability-based goal
checking after the fixture exposes its requirements, and report case-study
outcomes separately from relationship-assessment metrics.

The live pipeline now records reviewer decisions in a private local ledger
(`data/reviews/live-review-decisions.jsonl`) with `run_id`, `hypothesis_id`, a
target fingerprint, action, and reason code. The
records are joined to the current live run for counts. **No matched-target
benchmark has been completed in this work**, so we do not yet
report chain-family precision, per-step approval rates, inter-reviewer
agreement, or the effect of the review gate. Reviewer identities are not
recorded, so inter-reviewer agreement cannot be computed from current
artifacts. Whether the LLM's bounded continue-or-stop decision improves on a
deterministic assertion rule remains an open, untested empirical question.
