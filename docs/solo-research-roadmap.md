# Solo researcher roadmap

This roadmap reorders the feature catalog around measurement and the current
evidence-to-candidate-to-validation workflow. A feature is ready to expand only
after its fixture and evaluation gate pass. A single local demonstration is
not a discovery-rate result.

## Gates before feature expansion

### 0A. Labeled candidate set and ranking calibration

Build a versioned set with known positive paths and matched competing paths.
Annotators receive neutral candidate IDs and evidence summaries without
ranking score, review tier, partial-citation state, citation warnings, or the
expected result. Keep unresolved paths unjudged; do not treat them as
negatives. Bind judgments to the exact ranking digest and report precision at
K, known-positive recall where labels support it, label coverage, and ties.
After labels are frozen, stratify precision by any available ranking metadata
with `--stratify-by`.

The repository has an evaluator but does not yet have an independent decoy
label set. This gate is blocked until those judgments exist; fixture-derived
labels remain post-hoc controls.

### 0B. Saved HTTP response replay

Define a versioned `SavedResponse` contract and an opt-in capture hook. Store
status, a bounded header allowlist, and only the JSON paths referenced by the
recipe's assertions or extraction steps. Offline replay runs through the
existing validator assertion code, makes zero network requests, and reports
recorded-response provenance instead of claiming a new live observation.

The validator-level contract, capture hook, and exclusive `SavedResponseSource`
are implemented in `validation/saved_response.py`. A local Tier A fixture
records one response and replays to the same outcome with zero replay
transport calls. The F1 evidence still has redacted summaries rather than
selected response values, so F1-specific replay needs a newly captured,
explicitly authorized fixture.

## Capability sequence

Every row needs its own fixture and a metric on the labeled cohort before the
next feature starts.

| Order | Work | Required fixture and gate | Safety boundary |
|---|---|---|---|
| 1 | HAR and OpenAPI ingestion | Paired valid/malformed files; report parsed request or operation coverage, unsupported count, and secret-redaction rate. Compare candidate acceptance and Tier A rates on the same labeled evidence before and after ingestion. | Import only; no request replay. Do not persist cookie, token, or body values. |
| 2 | Multi-session IDOR | Positive and matched-negative local cases; report E1/E2 yield and false-positive rate across labeled cases. | Use two named, user-supplied test sessions; keep each request under current scope and approval checks. |
| 3 | Interactive request re-entry | Failed-step fixture; report the share of edits re-entering review and the number of requests sent without reapproval (must be zero). | An edited request returns to review and is scope-checked before any retry. |
| 4 | Race burst executor | Positive and negative state-transition fixtures; report E2 precision and false-positive rate at each configured burst count. | Explicit opt-in, bounded count and rate, per-step review. State readback is a separate reviewed candidate step with its own confirmation. |
| 5 | Multipart upload chain | Benign upload and matched rejection fixtures; report confirmation precision across the labeled cohort. | Use inert canaries and existing scope/review gates. A follow-up access request is its own candidate step. |
| 6 | Playwright and stored XSS | Browser fixtures plus DOM evidence and assertion-schema cases; report precision on labeled positive and negative pages. | Treat JavaScript execution as a separate review profile with explicit opt-in; add `dom_snapshot` and `dom_contains` evidence before claims. |
| 7 | Persistent local retrieval | Paired runs with and without persistence on the same frozen labeled inputs; report candidate acceptance, Tier A, and precision deltas. | Local-only cache with a clear/delete path; persistence earns no quality claim without a measured improvement. |

### Deferred pending new infrastructure

Keep SSTI and deserialization OOB verification disabled until the project has a
controlled callback service, an `oob_callback` evidence source, a
`callback_received` assertion, and a review gate for outbound callbacks. A
time-delay or DNS placeholder is not a substitute for that infrastructure.

## Existing progress

The repository already has the evidence-grounded candidate parser, guarded
Tier A execution, saved provider-response parsing, a lifecycle CLI, and
validator-level saved HTTP response capture/replay. The lifecycle CLI does not
yet expose the new HTTP response source. Scanner capture remains separate.
Partial citations cannot reach Tier A. These changes establish workflow and
measurement controls; they do not establish class breadth or ranking quality.
