# Execution plan: close the unattended limited-scope loop

## Product acceptance condition

One unattended run starts from an explicitly scoped target and scanner set,
captures and normalizes observations, selects findings, generates and audits
candidates, applies an automatic class-scoped review decision, validates
eligible candidates through the existing scope checks, and writes a report.
There is no manual stage transition. Anything outside the run's explicit
allowlist stops before validation and is recorded.

The run must end cleanly on provider failure, malformed or empty output,
scope-denied requests, rate or request-budget limits, and a kill-switch event.
The resulting report must show what ran, what stopped, and why. Closing this
loop is an orchestration and safety result; it is not a ranking-quality result.

## Baseline in the repository

- The live pipeline in `main.py` already joins scanner execution, finding
  normalization, reasoning, candidate generation, review, validation, and
  reporting. Structurally eligible Tier A search candidates can auto-pass
  current preflight. Other hypotheses still use interactive review.
- `web_chain_cli.run_lifecycle` coordinates saved evidence through generation
  or saved-response parsing, local audit, Tier A preflight, and optional
  validation. It does not begin from a target or launch scanners.
- Automatic Tier A preflight verifies current policy, recipe completeness,
  scope, strong confirmation, citation state, and step safety. It has no
  configuration-driven class allowlist. Search candidates also currently map
  to a generic chain type, so class identity must be made explicit before a
  class-based unattended policy can operate.
- Partial citation parsing keeps cited support for review, but partial
  candidates cannot reach Tier A. Saved provider-response text can be replayed
  through the local parser without another provider call.
- The recorded F1 provider response did not yield a normalized Tier A
  candidate. No F1 validation request was made.
- `SavedResponse` capture and replay are implemented in the validator API and
  covered by a one-step mocked transport test. They are not connected to the
  lifecycle CLI. Keep them as test infrastructure, with recipe binding as a
  harness correctness fix.
- Ranking evaluation code and two post-hoc positive controls exist, but labels
  and decoys are outside this execution plan. They do not gate the live loop.

## Work order

| Order | Work | Done when | Evidence to save |
|---|---|---|---|
| 1 | Start lifecycle from target and scanners | A single unattended run invokes existing capture, normalization, candidate, audit, and validation components under one explicit scope contract and produces a terminal report. No stage pauses for operator input. | Local target run, stage statuses, config/input hashes, scanner outputs, generation outcome, final report |
| 2 | Add class-scoped automatic review | Candidates must be complete, scoped, strong, fully cited, non-partial, and in the configured class allowlist. Every decision and per-request scope check is recorded. Anything outside the allowlist is stopped before validation. | Allowed and rejected candidate fixtures, review-event ledger, zero-request assertions for rejected candidates |
| 3 | Close unattended stop and accounting gaps | Kill switch cancels an in-flight request and terminates scanner children. Scanner request counts are enforced against budgets using reliable instrumentation. Unsupported accounting causes unattended mode to stop before dispatch. | Child-process and local-server cancellation runs, cap tests, request ledger reconciliation |
| 4 | Add HAR and OpenAPI input | Imports feed normalized candidate evidence without replaying imported requests; the live loop applies the same class, scope, review, and budget gates. | Valid/malformed fixtures, redaction results, end-to-end local run |
| 5 | Add multi-session IDOR and reviewed request re-entry | Each capability has a safe fixture and an unattended policy that preserves per-request approval and scope checks. | Positive/negative fixtures, review and request logs |
| 6 | Reconsider deferred capabilities | Race, browser, upload, and OOB workflows each have explicit action limits and local fixtures before entering the allowlist. | Capability-specific safety and outcome reports |

## Implementation details

### Lifecycle and generation

Reuse the existing `main.py` pipeline and the functions already called by
`run_lifecycle`; do not build a parallel scanner, parser, or validator. Factor
shared stages where needed so both entry points call the same normalization,
candidate audit, scope policy, and reporting code.

An unattended run requires an explicit scope file, scanner selection, and
nonempty class allowlist. Provider errors, malformed JSON, parser rejection,
partial candidates, and zero candidates become reason-coded terminal or
candidate outcomes. The runner never waits for an interactive reviewer. It
may continue with an independent candidate only if the run policy explicitly
allows it and all gates pass.

### Class review policy

Store the class allowlist in run configuration, not in a code constant. Add a
stable candidate class identity that is derived from audited evidence and
recipe metadata. Preserve the existing structural gates and recheck scope
immediately before every request. Class membership alone never grants
approval.

### Stop behavior and scanner accounting

The current kill switch blocks later Python requests and terminates scanner
children, but cannot interrupt a Python request already in flight. The current
scanner integration also lacks complete request totals for opaque subprocesses.
Treat these as release blockers for unattended mode. Use cancellable HTTP
transport and an instrumented scanner egress path, or refuse unattended runs
for scanners that cannot provide enforceable counts.

### Saved-response test harness

Keep offline HTTP replay for deterministic validator tests. Bind fixture
records to the exact candidate recipe digest and assert a mismatch fails
closed. This improves test validity; it is not a user workflow or a release
gate for the target-to-report orchestration beyond its role in exercising the
same validator code without target traffic.

## Claims and exclusions

The product can claim an unattended limited-scope loop only after the first
end-to-end local target run satisfies the acceptance condition and the failure
fixtures prove that rejected or out-of-scope candidates send no requests.
Existing positive-control rank-1 recoveries, the 2,844-path graph output,
structural exclusions, and Tier A readiness do not establish that result.

Labels, decoy sets, precision@K, and ranking calibration are separate research
work. The project makes no discovery-rate or general class-transfer claim
without that separate evaluation. SSTI/deserialization OOB verification stays
disabled until controlled callback infrastructure and an outbound-callback
review gate exist.
