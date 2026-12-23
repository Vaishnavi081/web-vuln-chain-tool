# Privilege semantic evaluation v2

## Purpose and boundary

This research-only evaluation separates three questions that were combined in
the first comparison. It asks whether a field may relate to authorization,
whether the observed operations support a directed workflow, and whether a
security effect was actually observed. The tasks have separate prompts,
schemas, labels, and scores.

The runner does not load an application profile and does not change passive
candidate discovery, contract binding, the live pipeline, or the unattended
allowlist. A field-name interpretation is a review hypothesis. It does not
show that an application accepts or stores a value, changes privileges, or has
a vulnerability. Route and field observations cannot establish a security
effect by themselves.

## Corpus and evidence classes

The case inventory is in
[`data/privilege_semantics_v2/cases.json`](../data/privilege_semantics_v2/cases.json).
The nine cases contain the captured membership fixture case, six constructed
metadata controls from v1, and two constructed recorded-dependency examples.
Only the membership case comes from scanner-captured application evidence.
Constructed cases are stipulated scenarios. The two dependency records are
constructed transaction metadata, not live browser or server observations.

Ground truth is stored separately in
[`data/privilege_semantics_v2/ground_truth.json`](../data/privilege_semantics_v2/ground_truth.json).
The model prompt does not contain these labels or the case identifier. Field
context comes from the captured form labels or stipulated synthetic context.
Workflow labels distinguish `possible`, `evidence_supported`, `insufficient`,
`contradicted`, and `ambiguous`. An evidence-supported status must cite a
recorded dependency in the matching direction. A contradicted status must cite
a dependency in the reverse direction. Effect status is scored separately.

The workflow includes positive, negative, incomplete, and ambiguous examples.
The cases distinguish a plausible relationship from direct recorded
producer-to-consumer evidence. They do not establish a security effect.

## Factorized tasks and scoring

For each case, the same inventory is used in two conditions. `ai_only` receives
no retrieved documents. `ai_plus_rag` receives up to three locally retrieved
documents. Both conditions receive the same task-specific evidence, field
context, response schema, and instructions. Each case gets a field task and a
workflow task.

The runner scores field labels and workflow direction/status separately. It
also counts correct and incorrect abstention cases, invalid responses, and
provider failures. A sentence-scoped rule flags unhedged claims that the server
accepts, requires, stores, grants, or changes a value. This is a review screen,
not a semantic verifier. Citation counts and references to judged-relevant
documents are recorded separately. Neither citation presence nor reference
frequency demonstrates that retrieval improved reasoning. Exact case pairing
is reported when both conditions complete. A correct abstention requires the
expected abstention output with no additional unsupported prediction.

The workflow's `security_effect_status` score is independent of the relationship
score. There are no captured effect observations in this corpus, so an output
claiming an observed or contradicted effect is recorded as an unsupported
effect-status claim. A valid observation citation is not treated as proof of
effect.

## Retrieval evaluation

The local TF-IDF retrieval condition is evaluated without a model call using
separate document relevance judgments in
[`data/privilege_semantics_v2/retrieval_ground_truth.json`](../data/privilege_semantics_v2/retrieval_ground_truth.json).
The report includes case-level top-three precision, recall, and nDCG, plus
macro averages. The incomplete case has no retrieval need and is excluded.

These relevance grades are human-prepared research judgments over this small
corpus. They are not an independent multi-rater benchmark, and changes to the
judgments can change the retrieval metrics. The scores describe whether this
retriever returned documents judged useful for field interpretation. They do
not measure whether a model used those documents correctly.

The current offline baseline covers eight cases. It has macro precision@3 of
0.375, macro recall@3 of 0.354, and macro nDCG@3 of 0.612. These values use the
fixed local TF-IDF retriever and the judgments above. They do not establish
that retrieval helps model output quality.

## Exact payload inspection

Preparing a bundle writes the exact system prompt, user prompt, and response
schema for every request. The bundle replaces all operation origins with
`https://application.invalid`. It excludes ground-truth labels, profiles,
credentials, raw request bodies, and the live target origin.

The serialized request payload, provider, model, and token limit are covered by
`payload_sha256`. Before any future provider request, inspect the prepared file
and approve that exact hash. `run` rejects a changed bundle or a hash that does
not match the prepared bundle. No v2 provider call has been made.

The prepared [Gemini inspection bundle](../data/privilege_semantics_v2/payload-review/gemini-factorized-v2.json)
contains 36 requests for nine cases with model `gemini-3.1-flash-lite` and a
1,600-token response limit. Its SHA-256 is
`6ab3fa202294203d3b21d8724ac754c64cccb30d41808adb32acdea103313070`. The
serialized prompts were checked for ground-truth field names, the captured
loopback origin, and case identifiers. None is present in provider prompt
content. The phrase `workflow_assessments` appears as an output-schema key.

### Payload scope audit

Manual inspection found additional material in this bundle beyond the
previously approved methods, routes, request-field names, and general OWASP
guidance. Some prompts contain response-field names, operation and observation
IDs, observed form labels, and synthetic dependency records with direction and
field references. The RAG condition also includes reviewed example and
evaluation-guidance text alongside official security guidance. These contents
would be sent as prompt evidence. They are not profiles, raw request bodies,
credentials or credential values, ground-truth labels, or the live target
origin.

The earlier approval did not explicitly cover all of this additional material.
The prepared bundle has not been sent. Its exact hash requires explicit review
and approval before a provider run.

Prepare a Gemini bundle locally with:

```bash
.venv/bin/python -m benchmarking.privilege_semantic_factorized_eval prepare \
  --provider gemini \
  --output /tmp/gemini-factorized-v2-review.json
```

After inspecting the exact file and approving its printed hash, a provider run
would use a fresh output path and that same hash:

```bash
.venv/bin/python -m benchmarking.privilege_semantic_factorized_eval run \
  --bundle data/privilege_semantics_v2/payload-review/gemini-factorized-v2.json \
  --approved-sha256 APPROVED_BUNDLE_SHA256 \
  --output data/privilege_semantics_v2/results/gemini-factorized-v2.json
```

This document records an evaluation design and local retrieval baseline. It
does not report model performance because no v2 provider output exists.

## Reproduction

Run the isolated tests without external calls:

```bash
.venv/bin/python -m pytest -q tests/test_privilege_semantic_factorized_eval.py
```

The complete suite should also be run before a code change is accepted. The
focused tests cover task separation, profile and label exclusion, origin
anonymization, exact-payload hash checks, evidence references, direction checks,
abstention scoring, and offline retrieval scoring.
