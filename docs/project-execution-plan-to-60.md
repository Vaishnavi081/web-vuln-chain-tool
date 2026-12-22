# Execution plan: from the current baseline to a measured 60%

## Purpose

Use the supplied 35–40% assessment as a planning baseline, then advance only
when an artifact or run meets a stated acceptance condition. The percentage
weights are subjective project tracking; they are not a measured probability
of completion.

The capability catalog is sequenced in the
[solo researcher roadmap](solo-research-roadmap.md). This work order keeps its
measurement and saved-response prerequisites ahead of additional feature work.

## Current baseline from the repository

- Two post-hoc positive-control replays exist: Basket IDOR and Forged Review.
  Both recover the known path at rank 1, and each returns exactly one
  candidate. This confirms replay on those fixtures; it does not measure
  precision among competing paths. See
  [`positive-control-summary.json`](../research/chain-recovery/positive-control-summary.json).
- The saved Juice Shop report produces 2,844 paths. Its structural audit found
  no unsupported edges or invalid paths among those outputs. That is a useful
  exclusion check, but it cannot supply ranking negatives. Cross-host and
  predicate-mismatch cases rejected before path generation test rule
  enforcement, not score calibration. See
  [`juice-shop-structural-audit.json`](../research/chain-recovery/juice-shop-structural-audit.json).
- Ranking is not completely tied: all top 100 share weakest-hop score 0.35,
  while mean hop strength splits them into groups at 0.475 and 0.4. This is
  still an uncalibrated prior without independent labels. See
  [`graph-build-measurement.md`](graph-build-measurement.md).
- Forged Review F1 has captured linked evidence but no normalized candidate.
  The records show Gemini parse and DNS failures, a Groq HTTP 400, and a later
  Gemini response that failed local citation validation. These attempts use
  one evidence input, not independent cases. See the
  [held-out measurement record](tier-a-rate-measurement-plan.md#f1-result).
- Tier A automatic approval and scoped execution are implemented and covered
  by existing tests. No saved run shows an unedited, model-generated F1
  candidate passing that path through E1.

## Work order and gates

| Order | Work | Dependency | Done when | Evidence to save |
|---|---|---|---|---|
| 1 | Add a blinded labeled ranking evaluation set | Saved rankings and independent path judgments | Judge positive paths and matched decoys without scores, tier, partial state, or citation warnings. Report label coverage and precision@K by requested strata; do not call unjudged paths negative. | Versioned ranking digest, blind annotation packet, judgments, stratified results |
| 2 | Add `SavedResponse` capture and offline HTTP replay | Existing validator assertion language and one local fixture | Capture status, bounded headers, and only recipe-referenced JSON paths; key records by candidate ID and step ID. Replay through the existing assertion code with zero network calls and label results as recorded-response replay. | Schema, response fixture, no-network replay report, redaction review |
| 3 | Check structural rules with paired cases | Existing graph rules | For each closed rule, save one valid and one deliberately violating input (cross-host and exact predicate mismatch). Report rule conformance separately from rank quality. | Paired input/output artifacts and a short audit report |
| 4 | Establish a parseable generation run | Frozen prompt/policy and a provider call with destination authorization | A single response records provider, model, prompt/policy hashes, attempts, accepted/partial/rejected counts, tier, readiness, and sanitized errors. | Generation record plus normalized candidate artifact or sanitized failure |
| 5 | Exercise the Tier A path on F1 | Order 4 returns an eligible recipe; Juice Shop remains explicitly in scope | Preserve the recipe; use the current scope and per-request checks; record approval decisions and E1 assertions. Keep offline replay results distinct from new live observations. | Candidate hash, response/replay provenance, decision record, E1 summary |
| 6 | Measure the second class and small cohort | Orders 1, 4, and 5; four held-out evidence bundles | Complete the registered cohort, including provider failures and zero-candidate inputs. Report per-input generation, Tier A, readiness, E1, and ranking metrics separately. | Immutable per-input records and cohort table |
| 7 | Complete the run lifecycle around capture and replay | Existing capture, candidate, approval, and validation modules | Coordinate capture → generation/replay → audit → gated execution → report with durable status, hashes, and safe stop behavior. | Stage-by-stage local run and failure-path records |
| 8 | Add streaming only after lifecycle is replayable | Order 7 and a concrete event source | Events are deduplicated and routed through the same review and scope gates. | Replayable event fixture, event trace, duplicate and fail-closed results |

## Execution details

### Progress recorded during execution

The reusable, data-driven evaluator is available in
[`benchmarking/chain_ranking_eval.py`](../benchmarking/chain_ranking_eval.py),
with its label contract and command documented in
[`chain-ranking-evaluation.md`](chain-ranking-evaluation.md). It binds labels
to an exact ranking digest, reports score ties, leaves precision undefined
when ranked candidates are unjudged, and accepts arbitrary dataset and finding
IDs. It now also reports precision@K by arbitrary ranking metadata fields,
which supports later review-tier and partial-citation analysis after blind
judgments are frozen. This completes more of the evaluation-tooling portion of
order 1, but the labeled
candidate set is still outstanding: the repository has no blinded decoy labels,
so no new precision or ranking-quality result is claimed.

The rule-conformance runner is available in
[`benchmarking/chain_structure_eval.py`](../benchmarking/chain_structure_eval.py).
Its external manifest contains one exact same-host predicate match, one
same-host predicate mismatch, and one cross-host match control. The saved run
[`structural-rule-evaluation.json`](../research/chain-recovery/structural-rule-evaluation.json)
passed all three expected edge outputs. This completes the synthetic rule
control in order 2; it does not create ranking negatives or estimate accuracy
on target findings.

The configured Gemini call in the restricted workspace is recorded in
[`candidate-generation-gemini-once.json`](../data/tier_a_measurement/f1/candidate-generation-gemini-once.json);
it failed at DNS before returning a candidate. Automatic review rejected an
initial network-enabled retry because it would send non-public security
assessment evidence and derived findings to Gemini without specific
destination authorization. After the user explicitly authorized one Gemini
attempt, the provider returned valid JSON, but local parsing rejected the
candidate because a supporting evidence record lacked a citation. The
sanitized record is
[`candidate-generation-gemini-authorized.json`](../data/tier_a_measurement/f1/candidate-generation-gemini-authorized.json).
No candidate reached Tier A, and no validation requests were made.

The candidate parser now isolates malformed response items, preserves valid
siblings, and retains only cited support records when a candidate has
incomplete citation coverage. Such candidates carry an evidence issue and
cannot pass Tier A. Saved provider response text can be replayed locally
through the current parser without another provider call. The new
`web_chain_cli.run_lifecycle` module connects saved evidence to candidate
generation or replay, local audit, Tier A preflight, and explicitly requested
scoped live validation. Scanner capture is still a separate stage, and the
F1 fixture contains redacted response summaries rather than full HTTP bodies;
offline replay of validation responses is therefore not implemented or
claimed. A labeled decoy set is also still outstanding, so ranking calibration
remains blocked on independent path judgments.

### 1. Separate rule controls from rank calibration

Do not add rejected cross-host or predicate-mismatch paths to the 2,844-path
ranking denominator: the current builder correctly excludes them before
ranking. Use paired cases to measure those exclusions. For ranking, label paths
that the current proposer actually emits. Start with the two known positive
fixtures, then add decoys and blind review of a sampled candidate set. Keep the
two positive-control records as development evidence unless independent labels
are collected without seeing the expected paths.

The existing single-candidate replays give no meaningful P@K discrimination.
Report their known-path hit separately. Do not pool them with the 2,844-path
graph output as though they share a candidate universe.

### 2. Capture and replay only bounded response projections

The versioned `SavedResponse` contract, opt-in capture hook, and exclusive
`SavedResponseSource` are implemented. The validator-level fixture produces
the same Tier A outcome in live-mock and saved replay, with zero replay
transport calls. Records are keyed by candidate ID and step ID. The F1 fixture
does not contain selected JSON values, so it cannot be replayed offline from
its current redacted summaries. A new explicitly authorized capture is needed
for F1-specific replay.

### 4. Resolve provider failure without changing the measurement protocol

Keep the frozen prompt, audit policy and F1 evidence hash unchanged while
diagnosing generation. First use a saved response or local stub to check the
normalizer against the expected recipe schema. For a provider call, save only
sanitized status and response diagnostics; never persist credentials or raw
secrets. If a provider returns a parseable candidate, classify that response
with the frozen local audit. Record any prompt or policy edits as a new
version, and restart the held-out batch if those edits use F1 evidence.

### 5. Validate only after generation succeeds

Run a generated Tier A recipe only against the already scoped local Juice Shop
target. Preserve the unedited candidate and its hash. Keep approval events,
per-request scope checks, response redaction and fail-closed behavior in the
existing execution path. The gate is an E1 assertion on the intended effect;
Tier A classification or auto-approval alone does not count as validation.

### 7. Build the live lifecycle in small, auditable stages

The first orchestration milestone should coordinate existing modules and save
stage outcomes; it should not create a second implementation of generation,
classification, scope checks or evidence grading. Each stage needs a stable run
ID and input hashes. A failure should stop downstream work and leave enough
redacted context to resume diagnosis. Add streaming only when the staged
lifecycle can replay and explain one complete local run.

## Scorecard update rule

Update the weighted estimate after each gate, with the artifact linked beside
the changed dimension. Do not award the proposed point gains in advance. In
particular:

- Positive-control replay is already complete; do not count it again as new
  progress.
- Structural-rule conformance can improve confidence in guardrails, but it
  does not calibrate ranking.
- A provider response counts as generation progress only if it yields a
  normalized candidate. A Tier A candidate counts as recipe progress; E1 is a
  separate validation result.
- Breadth increases only when another class reaches the stated validation
  level. Captured effect evidence and post-hoc fixture recovery do not count as
  model-authored class transfer.
- A measured rate needs the complete pre-registered denominator, including
  zero-candidate inputs and provider failures.

The practical near-term target is therefore: finish a real ranking evaluation
with honest labels, get one parseable F1 candidate, then exercise its guarded
path to E1. The 60% checkpoint should be reconsidered only after the small
cohort and live lifecycle gates have evidence.
