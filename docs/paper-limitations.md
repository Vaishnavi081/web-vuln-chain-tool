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
zero capability-transfer edges. Its default terminal goal check remains
class-based. The Basket IDOR E1 fixture recovers one positive path through
case-specific annotations written after the result was known. It has no
negative labels and does not measure blind annotation quality or independent
precision. The next study should add a separate labelled fixture, define its
terminal goal capability first, preserve static input hashes, and compare
candidate paths against an independently established chain label.

Future work should add that independent case study, expand the source corpus
with independent controls, assign a human adjudicator, and report case-study
outcomes separately from relationship-assessment metrics.

The live pipeline now records reviewer decisions in a private local ledger
(`data/reviews/live-review-decisions.jsonl`) with `run_id`, `hypothesis_id`, a
target fingerprint, action, and reason code. The
records are joined to the current live run for counts. **No matched-target
benchmark has been completed in this work**, so we do not yet
report chain-family precision, per-step approval rates, inter-reviewer
agreement, or the effect of the review gate. The ledger now accepts an optional
`reviewer` identifier (`--reviewer`) and `benchmarking.live_review` computes
pairwise agreement and two-rater Cohen's kappa when shared items exist, but
historical ledger rows lack reviewer identities and no multi-rater dataset has
been collected yet. Whether the LLM's bounded continue-or-stop decision improves on a
deterministic assertion rule remains an open, untested empirical question.

The concurrent-burst executor records an observation unless at least two
responses pass an explicit final-effect assertion. This is still a response
check, not an independent demonstration of a race or lasting privilege change.
When a Python request rate limit is configured, the burst is skipped as
inconclusive because the limit prevents a meaningful concurrency check. No
timing benchmark or measured performance improvement is claimed for this path.
The race-family fallback remains a sequential observation only; it does not
generate a concurrent burst. Offline graph rules can be supplied through the
library API or a validated CLI JSON file, and candidate links are restricted
to the same host. The CLI also accepts an explicit capability goal. Neither
control supplies missing reviewed capability annotations or verifies a chain.
The guided race fallback sends one sequential POST and checks an accepted
status only. It records no resulting state, so it remains observation-only and
cannot reach E1.

The live scan path now supports automatic approval for structurally complete,
strong Tier A candidates under the current review policy and active target
scope. Scope and step checks are repeated before each request, and candidates
that fail preflight remain in human review. This path has regression coverage,
but the held-out F1 generation did not exercise it. The single v12 provider
response failed recipe parsing and produced zero candidates. No automated
candidate yield or rate is claimed from F1.
