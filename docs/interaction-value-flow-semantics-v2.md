# Interaction Value Flow Semantics v2

## Decision

An exact response-to-request recurrence establishes an observed value flow when
the producer transaction completes before the consumer transaction begins.
It does not by itself establish that the repeated value identifies the same
application resource. A separate multi-signal rule can add an explicitly
`inferred` resource relationship when response structure, operation semantics,
route shape, timing, and a repeated response value also align. The inferred
relationship remains distinct from observed or confirmed identity. Details
are in
[`passive-har-resource-identity-inference-v1.md`](passive-har-resource-identity-inference-v1.md).

The earlier
[`generic-interaction-evidence-candidate-replay-v1.md`](generic-interaction-evidence-candidate-replay-v1.md)
and its result artifacts are preserved as historical evidence. This update
changes the current interpretation without rewriting those records.

## Candidate meaning

The deterministic candidate layer can use a value-flow link when both linked
observations have known, distinct principal references. It emits an incomplete
`multi_session_idor_read` hypothesis with reason
`OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW`. When the evidence meets the separate
resource inference rule, the candidate instead records an inferred resource
relationship and an `INFERRED_CROSS_PRINCIPAL_RESOURCE_RELATIONSHIP` reason.
In either case its semantic assessment remains `unknown`, it remains
incomplete, and it is ineligible for validation.

The candidate explicitly leaves these questions open

- Whether the value identifies a protected resource or a benign workflow
  token
- Whether the reading principal is outside the relevant authorization
  boundary
- Whether the observed response violates the application's intended policy

No resource claim is synthesized from a value-flow link alone. The separate
resource-relationship model records the multi-signal inference with basis
`inferred`, while observed and documented claims retain their own evidence
bases.

## Normal passive evidence path

`infer_passive_dependencies_from_har` exposes typed links from response JSON
values to later path or query values on its ordinary `PassiveDependencyResult`.
The library API
`analyze_passive_candidates` consumes that result directly. It carries the
links into the existing profile-independent candidate analyzer without
benchmark-specific value extraction or conversion into resource claims.

The bounded interaction-capture experiment also calls the same candidate
analyzer with typed links from its recorder. Its frozen replay reads typed
links from the preserved interaction artifact and ignores the older
same-resource claim. The new replay is
[`candidate-replay-v2.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-03/candidate-replay-v2.json).
Its one matched label is an operation-pair match against the predeclared
candidate ground truth. The candidate itself remains semantically unknown and
is not a verified vulnerability.

This joins normalized passive HAR evidence to deterministic candidate
assessment. It does not connect scanner route findings to interaction
execution, infer an application contract, or change the production CLI's
scan-to-validation behavior.

## Independent benign workflow check

The local export-ticket fixture uses a separate application shape

- `POST /exports/prepare` returns an opaque download ticket
- `GET /exports/download/{ticket}` uses that ticket under a second
  harness-tagged caller context
- The export endpoint returns a normal `ready` response

The test performs those local interactions, constructs a temporary HAR from
the actual requests and responses, and passes it through the ordinary HAR
normalizer and `analyze_passive_candidates` API. It tags the calls with
different test principal references. The fixture does not authenticate those
callers. The ticket is correlated as a response-to-path value flow. The
candidate remains semantically unknown, resource identity is not established,
and validation remains ineligible. The temporary HAR is removed after the
test and the ticket is absent from the normalized output.

This is a controlled local negative for IDOR semantics, not evidence about an
unfamiliar external application. It shows why value flow alone cannot be
counted as an IDOR discovery.

## Verification and limits

Focused tests cover link derivation, timing and ambiguity checks, the benign
export-ticket workflow, passive candidate handoff, and replay of the frozen
tenant-membership interaction capture. The live tenant-membership result
remains one controlled positive value-flow example. It does not establish
resource identity or authorization failure.

No profile, allowlist, validation rule, AI provider, or RAG behavior changed.
No validation requests are issued by passive candidate analysis.
