# Live candidate discovery v3 interaction capture

## Purpose and boundary

The v2 scanner capture observed route and form metadata for the local
tenant-membership fixture. It did not submit the forms, create an object, or
observe a producer-to-consumer identifier flow. This follow-up isolates that
acquisition gap with six explicit, bounded HTTP interactions against the same
loopback fixture.

This is a controlled interaction-capture experiment. The runner follows a
predeclared owner-to-actor sequence and checks its result. It does not claim
that the scanner independently inferred the sequence. The earlier Katana
capture remains separate and unchanged. No profile is loaded, no candidate
logic is changed, and no validation contract is run.

The pre-capture interaction ground truth is
[`tenant-membership-interaction-ground-truth-v1.json`](../data/live_candidate_discovery_v3/tenant-membership-interaction-ground-truth-v1.json).
The directional labels prepared from that plan are in
[`directional-ground-truth-v1.json`](../data/live_candidate_discovery_v3/directional-ground-truth-v1.json).
They assess the directed create-to-read relationship. They do not assert a
security grade or treat the reverse direction as contradicted.

## Bounded interaction sequence

The runner registers two principals, authenticates each in a separate session,
creates a record as the owner, and reads that same record as the actor. The
scope budget is six HTTP requests, with a 30-second run limit, a 10-request per
second limit, a 16 KiB response limit, and a 96 KiB cumulative response limit.
The target is restricted in code to an HTTP server bound to `127.0.0.1`.

The runner verifies that both authenticated subjects match their registration
responses, the principals are distinct, the owner created the record, and the
actor's request returns the same record and its owner identity. Dynamic
credentials, tokens, captions, and object keys remain in memory. Persisted
correlation references are run-local HMAC identifiers whose key is discarded.
The request ledger stores a redacted route template, lifecycle timestamps,
status, and byte counts. It does not store headers, request or response
bodies, or the loopback origin.

## Result

The frozen artifacts for run `a356cb28-ffd1-4e24-804a-0b2e59ad63bd` are in
[`data/live_candidate_discovery_v3/runs/tenant-membership-live-02/`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-02/).

| Stage | Result |
| --- | --- |
| Interaction acquisition | Six of six planned requests completed within the six-request budget. |
| Effect checks | All seven identity, ownership, distinct-principal, same-resource, and status checks passed. |
| Request accounting | The request ledger is complete with six dispatches and six completions. |
| Resource relationship evidence | One observed same-resource claim links owner creation to the actor read. The principal references are distinct. |
| Deterministic candidate discovery | Zero proposals. The expected create-to-read pair abstained with `OBJECT_ID_FIELD_ABSENT` and `OWNER_FIELD_ABSENT`. |
| Profile binding and validation | Not run. |

This result separates an acquisition gap from a discovery limitation. The
new capture contains enough transaction evidence for this runner to establish
the same-record, cross-principal relationship. The existing passive candidate
heuristic still does not propose the relationship because the observed field
names `record.key` and `record.audit.createdBy.subject` do not match its
current object-ID and owner-field trigger sets. Candidate logic was left
unchanged, so this is a measured discovery abstention rather than a tuned
pass.

The evidence claim is also deliberately narrow. The local capture harness
compares the returned and consumed record key and checks the two principal
contexts. It does not turn that relationship into a product-level vulnerability
finding, and it does not demonstrate generalization to an unfamiliar external
application. The fixture's vulnerable authorization behavior and explicit
interaction plan are known.

## Scanner and interaction evidence remain separate

The v2 scanner artifact remains the source of scanner-route evidence. This
v3 capture contributes six recorded Python HTTP transactions to a separate
inventory. It does not rewrite the Katana observations or claim that Katana
submitted those requests. The capture artifact records this separation and
the exact hash of the pre-existing scanner snapshot.

The discovery snapshot is written before scoring and before any profile load.
Its SHA-256 is recorded in the assessment. The assessment marks the earliest
failure stage as `discovery`, with one observable expected relationship, zero
matched candidates, one abstention, no false-positive candidates, and no
validation requests.

## Reproduction

Use the repository environment and choose a fresh output directory for each
run because evidence artifacts are created exclusively and are not overwritten.

```sh
.venv/bin/python benchmarking/capture_tenant_membership_workflow.py \
  --output-dir data/live_candidate_discovery_v3/runs/tenant-membership-live-03
```

The runner refuses a ground-truth file whose modification time is in the
future relative to capture start. The checked-in ground truth must remain
frozen for this experiment. The focused integration test is
`tests/test_capture_tenant_membership_workflow.py`.

## AI comparison status

The deterministic result is the baseline. The exact AI-only review bundle is
[`gemini-live-interaction-ai-only.json`](../data/live_candidate_discovery_v3/payload-review/gemini-live-interaction-ai-only.json),
with SHA-256
`bfb78edbeae20eed50e06aecb9a19d1ee0c0432cfc6a2edda48f1aed850c286f`. It was
approved for this request. Gemini returned a network failure before a model
response was available. Its failure record is
[`gemini-ai-only-assessment.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-02/gemini-ai-only-assessment.json).
One retry of the same approved payload completed. Its result is
[`gemini-ai-only-assessment-attempt-02.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-02/gemini-ai-only-assessment-attempt-02.json).
The model labeled create → read `supported`, cited both observations and the
resource-reference dependency, and omitted the reverse direction. Against the
two frozen labels, this is one exact match out of two, with one omitted
direction. Supported-direction recall is 1/1. The omission is not a correct
`unknown` judgment.

This output is a directional assessment of an already extracted dependency.
The input explicitly contains the producer-to-consumer record-key relation,
so the model did not independently discover that dependency from raw HTTP
records. It demonstrates that Gemini can classify this captured relation when
the local interaction harness supplies its correlation evidence. It does not
establish that AI recovered information the harness or deterministic
candidate stage had not extracted.

The existing retrieval corpus matched zero documents for the two captured
operations, so no AI-plus-RAG request was sent. Sending the same evidence a
second time without retrieved material would not test a distinct RAG
condition. The AI result therefore has no paired RAG comparison. Previous
approval for the v3 synthetic/scanner bundle does not cover these newly
captured interactions.

The follow-up generic value-flow extractor and candidate-stage replay are
documented in
[`generic-interaction-evidence-candidate-replay-v1.md`](generic-interaction-evidence-candidate-replay-v1.md).
The original zero-candidate artifact above remains unchanged.
