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
not match the prepared bundle.

The first [Gemini inspection bundle](../data/privilege_semantics_v2/payload-review/gemini-factorized-v2.json)
contained 36 requests for nine cases with model `gemini-3.1-flash-lite` and a
1,600-token response limit. Its SHA-256 was
`6ab3fa202294203d3b21d8724ac754c64cccb30d41808adb32acdea103313070`. The exact
bundle was approved and sent. All 36 requests failed at the provider boundary,
with 32 `api_error`, three `network_error`, and one `transient_http_error`.
There were no model completions, so this run produced no field, workflow,
abstention, or paired-comparison results. A diagnostic retry of its first
request returned a schema-complexity error from Gemini. The message said the
schema exceeded the provider's state limit. This is a provider configuration
failure, not a model abstention or reasoning result.

The initial 120-second-timeout attempt was interrupted while waiting for a
provider response and produced no artifact. Its exact number of submitted
requests cannot be established. A subsequent 20-second-timeout batch produced
the recorded 36 failures above. The one-request diagnostic replay is additional
to that batch and is not counted as a model result.

The replacement [Gemini v2.1 inspection bundle](../data/privilege_semantics_v2/payload-review/gemini-factorized-v2.1.json)
has the same prompts and evidence. It omits Gemini's provider-side
`responseJsonSchema` and retains the detailed JSON schema in the prompt. The
runner still applies its full local JSON and evidence-reference validator to
every output. This lets the experiment count malformed or schema-invalid
responses while avoiding Gemini's schema compilation limit. Google's
documentation notes that JSON mode without a provider response schema does not
guarantee strict schema conformance and can yield malformed JSON, which is
handled as an invalid response in this evaluation ([Gemini structured output
guidance](https://ai.google.dev/gemini-api/docs/structured-output)).

The v2.1 bundle contains 36 requests for nine cases, uses model
`gemini-3.1-flash-lite`, and has a 1,600-token response limit. Its SHA-256 is
`5c027d68587a9eea666f7cacbef18c4597c1afa17bfdbbfe2d6823cab3d173e0`. The
system and user prompt contents are unchanged from the approved v2.0 bundle.
The provider-side schema is absent. The user approved this exact v2.1 hash
after inspecting its contents.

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

The original approval for the narrower v1.2 payload did not cover all of this
additional material. The user later approved the exact v2.0 hash and then
approved the v2.1 hash above after inspecting its contents. The v2.1 bundle
retains the same prompt and evidence contents, with the provider-side schema
removed. Its result is recorded separately from the failed v2.0 run.

## Gemini v2.1 result

The 36-request batch used a 20-second transport timeout with zero retries. The
result artifact is
[`data/privilege_semantics_v2/results/gemini-factorized-v2.1.json`](../data/privilege_semantics_v2/results/gemini-factorized-v2.1.json).
Gemini accepted JSON mode. Provider failures and invalid outputs remain
separate.

| Condition | Completed | Invalid response | Provider failure |
| --- | ---: | ---: | ---: |
| AI-only | 15/18 | 2 | 1 network error |
| AI plus RAG | 12/18 | 1 | 3 network errors, 2 transient HTTP errors |

All three invalid responses were `ValueError` validation failures. The v2.1
artifact records their exception type but predates detailed invalid-response
messages, so their specific validation reasons are unavailable. Later runs now
record the sanitized error message. Provider failures are not scored as
abstentions or model outputs.

The comparison uses only cases completed in both conditions.

| Task | Paired cases | AI-only | AI plus RAG | Correct abstentions under v2 labels |
| --- | ---: | --- | --- | ---: |
| Field labels | 4 | 3/4 correct, 1 false positive | 4/4 correct, 0 false positives | 0 in both |
| Workflow direction and status | 7 | 1/7 exact, 6 non-exact rows | 1/7 exact, 6 non-exact rows | 0 in both |

All four paired field cases are constructed metadata cases. The captured live
`membership.access` field case completed in AI-only and was classified as
possibly authorization-related. Its AI-plus-RAG request failed at the provider,
so it is absent from the field comparison. The field results therefore provide
a small synthetic signal that merits replication. They do not demonstrate a
paired live-case improvement.

Workflow outcomes were unchanged across the seven paired cases. The single
exact match was the constructed enrollment-to-session dependency. On the
constructed reverse-dependency case, Gemini returned the observed reverse edge
as `evidence_supported`. Ground truth encoded the proposed forward direction
as `contradicted`, so the exact scorer counted the response as a mismatch. This
reveals a direction-label distinction to clarify in a future corpus version.
The current metrics are retained without changing labels after the run.

The v2 exact-key scorer called six rows false positives. A follow-up audit found
that five of them were model rows with the explicit `insufficient` status. They
were abstentions with a direction or status that differed from the single v2
ground-truth row. The sixth was the reverse edge supported by the constructed
dependency. The count of six is a non-exact-row count, not a false-positive
proposal rate. The separate
[`workflow-score-interpretation-audit.json`](../data/privilege_semantics_v2/results/workflow-score-interpretation-audit.json)
preserves this distinction. V2 correct-abstention totals also use exact v2
labels, so zero should not be read as evidence that Gemini produced no
abstention outputs.

No correct abstentions were recorded under the exact v2 label-matching rule.
Every completed workflow response marked the security effect `unobserved`, so
the model made no security-effect claims in these completed responses. The
field and workflow scores remain separate from that effect assessment.

The output screen flagged one field rationale and two workflow rationales in
AI-plus-RAG for possible unsupported server-behavior claims. Manual review
found one clear assertion that an operation accepts a nested field. Two other
flags came from conditional or negated wording. These are screening flags, not
ground-truth judgments. RAG outputs cited five documents in the field task,
four judged relevant by the small field-retrieval qrels. Workflow citations are
not covered by those field-specific relevance judgments.

The results do not establish a reliable RAG improvement. Four paired synthetic
field labels favored AI-plus-RAG, while the paired workflow score did not
change. Provider failures were higher in AI-plus-RAG, and the live field case
was not paired. One captured scanner case and constructed dependency examples
remain insufficient to establish live-application generalization.

Prepare a Gemini bundle locally with:

```bash
.venv/bin/python -m benchmarking.privilege_semantic_factorized_eval prepare \
  --provider gemini \
  --output /tmp/gemini-factorized-v2.1-review.json
```

After inspecting the exact file and approving its printed hash, a provider run
would use a fresh output path and that same hash:

```bash
.venv/bin/python -m benchmarking.privilege_semantic_factorized_eval run \
  --bundle data/privilege_semantics_v2/payload-review/gemini-factorized-v2.1.json \
  --approved-sha256 APPROVED_V2_1_BUNDLE_SHA256 \
  --output data/privilege_semantics_v2/results/gemini-factorized-v2.1.json
```

The v2.0 provider-failure record is in
[`data/privilege_semantics_v2/results/gemini-factorized-v2.json`](../data/privilege_semantics_v2/results/gemini-factorized-v2.json).
It is retained as a failed run. The v2.1 outputs above are diagnostic
observations on this small corpus. They do not establish general model
performance or application generalization.

## Reproduction

Run the isolated tests without external calls:

```bash
.venv/bin/python -m pytest -q tests/test_privilege_semantic_factorized_eval.py
```

The complete suite should also be run before a code change is accepted. The
focused tests cover task separation, profile and label exclusion, origin
anonymization, exact-payload hash checks, evidence references, direction checks,
abstention scoring, and offline retrieval scoring.
