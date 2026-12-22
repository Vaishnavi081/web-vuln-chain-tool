# Product roadmap: unattended limited-scope loop

The product goal is to close a bounded live loop from an explicitly scoped
target to a report without a manual review pause between stages:

`target + scanner set → capture → normalize → select findings → generate → audit → auto-review → validate → report`

Every request still passes the active scope contract and a recorded review
decision. Unattended mode requires an explicit, nonempty class allowlist and
scanner selection. A candidate that is incomplete, partial, weak, out of
scope, or outside the configured class allowlist is stopped before execution
and recorded. A failed or unparseable generation attempt produces a terminal
run report instead of waiting for a person or silently advancing.

## Current scope

- `main.py` already has a live target pipeline for scanner execution,
  normalization, candidate generation, review, validation, and reporting.
- Structurally eligible Tier A search candidates can already pass automatic
  preflight and per-request scope checks. Other hypotheses still enter the
  interactive human review path.
- `web_chain_cli.run_lifecycle` starts from saved evidence. It coordinates
  candidate generation or saved provider-response parsing, local audit, Tier A
  preflight, and optional validation; it does not start scanners.
- Partial citation acceptance retains cited support for review. Partial
  candidates cannot pass Tier A.
- `SavedResponse` capture and exclusive replay are validator-level test
  harnesses. They are not a lifecycle stage or a prerequisite for live runs.
- The parser currently gives search candidates a generic execution chain type.
  A stable, auditable class identity and a configuration-driven allowlist are
  needed before unattended class gating can be trusted.

The recorded F1 provider attempt did not produce a normalized Tier A candidate,
and no F1 validation request was made. The parser's partial-acceptance path
has not yet been exercised by a new live pipeline run. These facts describe
current behavior; they do not change the product goal into a ranking study.

## Implementation order

### 1. Start lifecycle from a target

Add a live entry to the lifecycle that reuses the existing scanner,
normalization, candidate-generation, audit, and validator components. It must
write a run ID, input/config hashes, scanner outcomes, generation diagnostics,
review events, validation results, and a final report. Avoid duplicate
implementations of scope or validation logic.

An unattended invocation must require an explicit scope contract, selected
scanner set, and class allowlist. Provider errors, malformed output, rejected
candidates, and zero-candidate output must close with a recorded terminal
status. Valid independent candidates may continue only when they pass every
gate.

### 2. Make review automatic for the configured class set

Use the existing completion, scope, strength, citation, and partial-candidate
checks. Add stable candidate class identity and read the permitted classes
from run configuration rather than a code constant. The reviewer records the
same policy version and per-step decisions as it does now, and rechecks scope
immediately before every request.

Unattended mode requires `complete`, `scoped`, `strong`, complete citation
coverage, no partial status, and membership in the configured class allowlist.
Any failed predicate stops that candidate before a request and writes a
reason-coded review event. An out-of-class candidate stops the unattended run
before validation unless a future explicit policy defines a narrower skip
behavior.

### 3. Make unattended stopping and request accounting real

Extend the kill switch so it can cancel an in-flight Python HTTP request and
terminate scanner children. Account for scanner requests against per-run
budgets. Where a scanner cannot expose reliable request counts, use an
instrumented egress path or reject unattended execution for that scanner; do
not report estimates as exact counts. Test cancellation, request caps,
timeouts, and stop behavior with child processes and a local target.

### 4. Add HAR and OpenAPI as input sources

Import requests or operations into the existing evidence and normalization
path without replaying imported traffic. Apply the same secret filtering,
class gate, scope checks, review events, request budget, and report format as
scanner-derived candidates.

### 5. Expand the supported workflows

Add multi-session IDOR, reviewed request re-entry, then the deferred race,
browser, upload, and OOB capabilities. Each needs its own safe local fixture
and explicit action policy before unattended execution is enabled.

## Test and release gates

Use local fixtures to demonstrate a complete run and its failure paths:

- one scoped in-class candidate reaches validation without an interactive
  pause, and records its approval and every per-request scope decision
- out-of-class, partial, incomplete, weak, and out-of-scope candidates send no
  requests and leave reason-coded records
- provider failure, malformed output, and empty candidate output terminate
  cleanly with a report
- kill switch and request-budget tests stop new and in-flight work and record
  the reason
- scanner request totals match an instrumented local fixture
- saved-response replay reuses validator assertions, rejects a recipe mismatch,
  and makes zero network calls

Ranking labels, decoys, precision@K, and calibration are outside this product
plan. They can be pursued separately if the project later needs published
discovery-rate claims. No discovery-rate claim follows from closing the loop.

## Deferred infrastructure

Keep SSTI and deserialization OOB verification disabled until a controlled
callback service, an `oob_callback` evidence source, a `callback_received`
assertion, and an outbound-callback review gate exist. A time-delay or DNS
placeholder is not a substitute.
