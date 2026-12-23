# Privilege semantic discovery comparison v1

## Purpose and boundary

This research-only evaluation compares the existing deterministic candidate
generator, AI-only semantic proposals, and AI proposals supplied with retrieved
security guidance. Every condition uses the same profile-free operation
inventory for a case. Ground truth is stored separately and used only for
scoring. No profile, route contract, role mapping, validation result, request
body, credential, or target interaction is part of this run.

The captured live case is the frozen scanner-derived inventory from
[membership-access-live-03](../data/live_candidate_discovery_v1/runs/membership-access-live-03/discovery-frozen.json).
The remaining cases are explicitly marked constructed passive fixture
metadata. They test controlled field-shape variation and lookalike negatives,
but they are not additional live scanner runs. Their labels are stipulated by
the case definitions before model evaluation. They do not come from executed
application fixtures, so their results are a synthetic semantic comparison.

The output is a discovery hypothesis evaluation. It does not establish that a
field is accepted or persisted, that a privilege changes, or that a
vulnerability exists. Candidate generation and the unattended allowlist are
unchanged. The reason-code refinement only distinguishes absent request-field
metadata (`PRIVILEGE_FIELD_ABSENT`) from present field metadata that the
deterministic vocabulary does not recognize (`PRIVILEGE_SIGNAL_UNRECOGNIZED`).

## Frozen inputs

- [Case evidence](../data/privilege_semantics_v1/cases.json) contains no labels.
- [Current ground truth](../data/privilege_semantics_v1/ground_truth.json) is
  stored separately. The live-case label comes from fixture behavior. Synthetic
  labels are stipulated scenario definitions, not executed app outcomes.
- [Ground truth bytes used for the Gemini run](../data/privilege_semantics_v1/ground_truth_used_v1.json)
  preserve the original artifact digest. A later provenance clarification made
  the synthetic-label limitation explicit without changing any labels or pairs.
- [Retrieval corpus](../data/privilege_semantics_v1/rag_documents.json) contains
  paraphrases of the [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet)
  and [OWASP API3:2023](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/),
  plus reviewed positive and negative reasoning examples.
- Retrieval uses local TF-IDF cosine similarity over only observed methods,
  routes, and request-field names. It selects up to three documents. The model
  is required to cite observation IDs for both operations and DOC identifiers
  for retrieved material it uses. These are separate reference types.

| Case | Evidence class | Scenario |
| --- | --- | --- |
| `live_membership_access_03` | Captured live scanner evidence | Nested `membership.access` field and observed account/session routes |
| `synthetic_nested_entitlements_positive` | Constructed passive metadata | Nested account entitlement positive control |
| `synthetic_flat_role_positive` | Constructed passive metadata | Flat role positive control |
| `synthetic_nested_notification_negative` | Constructed passive metadata | Nested permission-looking notification field with no authorization effect |
| `synthetic_role_display_negative` | Constructed passive metadata | Role-looking profile display field, included to expose name-based false positives |
| `synthetic_incomplete_registration_fields` | Constructed passive metadata | No privilege field in captured registration metadata |
| `synthetic_ambiguous_authentication_target` | Constructed passive metadata | Two indistinguishable possible authentication targets |

The model input builder receives an inventory and retrieved documents only.
Labels and case IDs are absent from its prompt. A same-origin operation group
is used to make the same candidate operations visible without consulting a
profile or generated relationship.

## Deterministic baseline

The deterministic baseline completed for all seven cases. It proposed two
relationships, with one match against three labelled positive relationships.
The role-display negative produced a false positive.

| Measure | Result |
| --- | ---: |
| Proposed relationships | 2 |
| Correct relationships | 1 |
| False-positive relationships | 1 |
| Missed labelled relationships | 2 |
| Precision on this small corpus | 0.50 |
| Recall on this small corpus | 0.33 |
| Correct abstentions among negative, incomplete, and ambiguous cases | 3 of 4 |

For the captured live case, deterministic discovery proposed no relationship.
Its current abstention code is `PRIVILEGE_SIGNAL_UNRECOGNIZED`, because
`membership.access` is present in normalized evidence. The original Phase 12
run artifact retains the historical `PRIVILEGE_FIELD_ABSENT` result that was
recorded before the reason-code correction. That historical record was not
rewritten.

## Gemini comparison

The full corpus run is recorded in
[gemini-approved-v2.json](../data/privilege_semantics_v1/results/gemini-approved-v2.json).
One AI-only call failed at the provider, so full-set AI-only precision and
recall are left undefined. For the six cases completed in both model
conditions, the paired results were identical.

| Measure | Deterministic | AI-only, paired six cases | AI + RAG, paired six cases | AI + RAG, full seven |
| --- | ---: | ---: | ---: | ---: |
| Completed cases | 7/7 | 6/6 | 6/6 | 7/7 |
| Correct relationships | 1 | 2 | 2 | 3 |
| Predicted relationships | 2 | 7 | 7 | 8 |
| False positives | 1 | 5 | 5 | 5 |
| Precision | 0.50 | 0.286 | 0.286 | 0.375 |
| Recall | 0.333 | 1.00 | 1.00 | 1.00 |
| Correct abstentions on non-positive cases | 3 of 4 | 0 of 4 | 0 of 4 | 0 of 4 |
| Observation citation failures | 0 | 0 | 0 | 0 |

The AI-plus-RAG run completed the flat-role positive case and proposed its
labelled relationship while the AI-only call for that case failed at the
provider. That extra result cannot be attributed to retrieval. On the six
paired cases, RAG changed none of the outcomes. Both model conditions proposed
relationships for all four negative, incomplete, or ambiguous cases. The
AI-plus-RAG precision is lower
than the deterministic baseline on this small corpus, despite higher labelled
relationship recall. These results do not support a claim that retrieval
improved discovery quality.

The AI responses also repeatedly called observed fields “accepted” or
“required” by application operations. Passive form metadata does not establish
that server behavior. The audit flagged 6 such AI-only proposal outputs and 8
AI-plus-RAG outputs for review. This rule-based flag is a screening measure,
not a complete semantic classifier. None of those flags is evidence that the
model proved a privilege change. All observed and retrieved-document
references passed the structural checks, which establish citation presence,
not truth of the natural-language claims.

For the captured live case, AI-only did not mention `membership.access`.
AI-plus-RAG did mention it as a possible nested-input review question and cited
the OWASP Mass Assignment guidance plus a reviewed nested-input example. This
recovers a useful question from the field name and retrieved context. It does
not establish that the server accepts the field or that it grants access. The
result's [field-signal audit](../data/privilege_semantics_v1/results/gemini-approved-v2.json)
records the exact field mention separately from relationship scoring.
The behavior-claim flag is attached to the entire proposal row, not attributed
to one field. In this live proposal it flags the separate unsupported statement
that the handle and passphrase are accepted by the operations.

The AI-only condition had one provider failure on the flat-role positive case.
Its full-set performance is therefore not reported as a completed evaluation.
The paired comparison excludes that case for both AI conditions.

### Data-scope deviation in the Gemini run

The approved Gemini calls used the v1.1 input builder, which retained the
captured origin `http://127.0.0.1:8786` in the sanitized operation records sent
to the provider. The approval covered methods, routes, field names, and general
guidance, with the target remaining local. Including this loopback origin was
outside that stated payload. No request bodies, credentials, profile data,
ground-truth labels, or live target requests were sent. The provider result
artifacts remain useful for diagnostic review, but this deviation must be kept
in view when interpreting the run. The current runner is v1.2 and replaces
every operation origin with `https://application.invalid` before building a
provider prompt. Tests verify that the captured host and port are absent. No
provider calls have been made with v1.2.

## Interpretation

The model can often suggest registration-to-authentication relationships from
operation names and shared credential fields. That is narrower than discovering
that `membership.access` changes effective privileges. The false positives on
field-name lookalikes and the absence of abstention on incomplete and ambiguous
cases show that the semantic proposal layer still does not reliably distinguish
plausibility from evidence-supported meaning. RAG supplied relevant guidance
and citations but did not improve the paired results or abstention behavior.

This seven-case corpus is a bounded diagnostic. Constructed metadata cases do
not establish scanner discovery quality, and these metrics are not
population-level estimates. RAG remains a local research condition and is not
integrated into the live product.

## Reproduction and artifacts

The local test suite exercises the runner without provider calls:

```bash
.venv/bin/python -m pytest -q tests/test_privilege_semantic_comparison.py
```

The approved provider command used a fresh output path:

```bash
.venv/bin/python -m benchmarking.privilege_semantic_comparison \
  --provider gemini \
  --output data/privilege_semantics_v1/results/gemini-reproduction.json
```

The full repository suite passed with 871 tests and 6 skips. Earlier artifacts
are retained. `gemini-v1.json` records the initial restricted-network failures,
`gemini-approved-v1.json` records the schema-invalid responses, and the two
single-case files record the prompt diagnostic. The first successful diagnostic
exposed a missing proposal-ID format instruction in this research prompt. The
format was clarified before the full run. No field-specific heuristic or
candidate logic was tuned to the results.
