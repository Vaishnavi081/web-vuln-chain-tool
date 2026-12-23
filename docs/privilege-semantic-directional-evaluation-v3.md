# Directional semantic evaluation v3 plan

## Why this version exists

Version 2.1 used an exact direction-and-status key comparison. Its summary
reported six workflow false positives among seven paired cases. An audit of the
actual responses found that five of those six rows had the explicit
`insufficient` status. They were abstention outputs. The sixth was the
`identity/sessions` to `members/enroll` edge, which the constructed recorded
dependency directly supports. The old counter therefore represents six
non-exact rows, not six unsupported positive relationship claims.

The historical v2.1 output and scores remain unchanged. The post-run audit is
[`workflow-score-interpretation-audit.json`](../data/privilege_semantics_v2/results/workflow-score-interpretation-audit.json).
It identifies each direction and status that produced the historical count.

## Directional labels

The new ground truth gives each ordered pair its own label.

| Label | Meaning |
| --- | --- |
| `supported` | A recorded dependency supports this exact direction. |
| `contradicted` | Recorded evidence refutes this exact direction. |
| `unknown` | Available evidence neither supports nor refutes this exact direction. |

The reverse direction is adjudicated independently. A supported `A → B` does
not imply that `B → A` is contradicted. A contradicted `A → B` receives a
supported `B → A` label only where an observed dependency directly supports
that reverse direction. Unknown directions have no decisive evidence refs.

The v3 labels are in
[`data/privilege_semantics_v3/directional_ground_truth.json`](../data/privilege_semantics_v3/directional_ground_truth.json).
It has ten cases and 22 ordered direction rows. The previous nine cases retain
their v2 labels in the v2 files. V3 maps the constructed supported example to
supported-forward and unknown-reverse. It maps the constructed reverse-flow
example to contradicted-forward and supported-reverse using the same explicit
dependency ID. Other possible, insufficient, and ambiguous v2 pairs map to
unknown in each direction. The new tenant-membership scanner case is unknown
in both directions because scanner route and form metadata do not contain a
recorded producer-consumer dependency.

## Ground-truth review before v3 model calls

The ten cases contain 22 ordered directions: 19 `unknown`, two `supported`,
and one `contradicted`. The two supported labels and the one contradicted label
cite `DC-EVAL-001` or `DC-EVAL-002`. Both IDs exist in the corresponding
constructed dependency records in the frozen v2 case manifest. Their producer
and consumer routes agree with the direction labels. The five legacy v2.1
rows with `insufficient` outputs remain explicit abstentions. The sixth
non-exact row is the reverse direction supported by `DC-EVAL-002`. This
classification is preserved in the separate legacy interpretation audit.

The label distribution is strongly imbalanced. All 19 unknown directions
come from cases without decisive directed dependency evidence, including both
captured live scanner cases. The three decisive labels occur only in the two
constructed transaction-metadata cases. Therefore, a v3 score can assess
evidence interpretation on this corpus, but it cannot establish detection
performance across independently captured positive and negative application
workflows. Direction rows also share case evidence, so report case-level
results alongside direction-level results and do not interpret 22 rows as 22
independent application trials.

The route references were checked against the source operation inventories.
That review found that the tenant-membership capture actually observed
`GET /vault/records/sample`. The initial v3 labels used the fixture contract's
template `/vault/records/{record_key}`, which is not the scanner-observed route
in this capture. Since this case is an evidence-only scanner input, both v3
directions now use `/vault/records/sample`. No model output has been scored
against the corrected v3 labels.

The dataset labels evidence support, not the fixture's hidden intended
authorization outcome. For example, the scanner's 401 read and form metadata
do not establish a create-to-read identifier flow. The unknown labels preserve
that evidence boundary.

## Reporting requirements

The scorer reports pooled direction-level accuracy, supported precision and
recall, correct abstentions, incorrect abstentions, false supported claims,
false contradiction claims, missed directions, omissions, and unadjudicated
proposals. It also reports each case's direction accuracy, the macro mean of
case accuracies, and the count and rate of cases with every adjudicated
direction correctly classified and no unadjudicated proposals. These case
summaries are descriptive because cases may share synthetic construction and
are not assumed to be independent application trials.

The output validator checks response shape, operation and observation
references, and whether cited evidence IDs exist. It does not discard a
supported or contradicted label solely because a cited dependency has the
opposite direction. Such a model claim remains in the directional score and
is recorded as an evidence-reference issue. This keeps false supported claims
visible while separately measuring whether their citations support the stated
direction.

V3 labels were prepared after the v2.1 evaluation. The existing results were
not rescored. These labels derive from the case evidence, the previous frozen
ground truth, and the explicit constructed dependency records. Freeze them
before any v3 model run. The scoring helper is
[`benchmarking/privilege_semantic_directional_v3.py`](../benchmarking/privilege_semantic_directional_v3.py).
It reports supported and contradicted claims, correct and incorrect
abstentions, omitted directions, and unadjudicated directions separately.
Its batch helper reports those direction-level totals alongside per-case
accuracy and complete-case match rates. An unadjudicated direction is held
outside the pooled directional label score and remains visible in the case
record until evidence is reviewed.

## Independent scanner evidence

The semantic research now references two scanner-captured local applications
with distinct workflows. The first is the nested workspace-membership mass
assignment fixture recorded in
[`live-candidate-discovery-evaluation-v1.md`](live-candidate-discovery-evaluation-v1.md).
The second is the tenant-membership IDOR fixture recorded in
[`live-candidate-discovery-evaluation-v2.md`](live-candidate-discovery-evaluation-v2.md).

The second capture observed four expected operations through route and form
metadata. It dispatched the read route without a session and received 401. It
did not capture the create response, resource identity, or a cross-account
read. Passive discovery abstained because object and owner evidence were
absent. This extends scanner evidence across two local applications. It does
not establish multi-application relationship discovery or exploit-chain
verification.

## Paired Gemini v3 results

The completed result artifact is
[`data/privilege_semantics_v3/results/gemini-directional-v3.json`](../data/privilege_semantics_v3/results/gemini-directional-v3.json).
All 10 AI-only requests completed. Eight of 10 AI-plus-RAG requests completed.
The RAG condition had one provider failure (`transient_http_error`) on
`synthetic_nested_notification_negative` and one local semantic-validation
failure on `live_membership_access_03`. The latter was retained as a failure
category, though the result artifact does not preserve a more specific reason.
Those two cases are excluded from the paired score.

The paired cohort contains eight cases and 18 adjudicated directions. Direction
accuracy counts omitted directions as incorrect.

| Paired metric | AI-only | AI-plus-RAG |
| --- | ---: | ---: |
| Exact direction labels | 7/18 (38.9%) | 8/18 (44.4%) |
| Correct supported directions | 2/2 | 2/2 |
| Correct contradicted directions | 0/1 | 0/1 |
| Correct `unknown` abstentions | 5 | 6 |
| Incorrect abstentions | 0 | 0 |
| False supported claims | 0 | 0 |
| Omitted adjudicated directions | 11 | 10 |
| Unadjudicated proposals | 3 | 2 |
| Cases with every direction correct | 0/8 | 0/8 |
| Mean per-case direction accuracy | 0.4063 | 0.4375 |

RAG's one additional exact direction was an `unknown` abstention in the
synthetic ambiguous-authentication case. It did not add supported or
contradicted discoveries. Both supported directions in the dataset are from
constructed transaction evidence, so the 2/2 result is not live positive
generalization evidence. The one contradicted direction was omitted in both
conditions. No direction-specific evidence-reference issues were recorded for
completed responses.

The tenant-membership live scanner case remained unresolved. Neither condition
returned either adjudicated workspace-to-vault direction. The captured route
and fields do not establish the missing create-response-to-read-request
dependency. Both conditions returned `unknown` for `POST /members` →
`GET /members` and `POST /auth/tokens` → `GET /auth/tokens`. Those operation
pairs have no v3 ground-truth adjudication. They are unadjudicated proposals,
not false supported claims.

The difference is a small exploratory signal from a highly imbalanced corpus.
The RAG condition also had two failures, leaving only eight paired cases. The
result does not establish a dependable workflow-discovery improvement or
generalization to unfamiliar applications.

## Reproducibility and next evaluation

The paired run used the exact reviewed bundle at SHA-256
`9d8a592480cd328c5c96289eeb0b7c5f7dab92de5911fcda8b798517b46c56f2`. The
runner is
[`benchmarking/privilege_semantic_directional_v3_eval.py`](../benchmarking/privilege_semantic_directional_v3_eval.py).
The request bundle is
[`payload-review/gemini-directional-v3.json`](../data/privilege_semantics_v3/payload-review/gemini-directional-v3.json).
It contained 20 requests, one AI-only and one AI-plus-RAG request for each of
the ten cases. Both conditions receive the same operation and dependency
evidence. The RAG condition adds only the retrieved documents. When retrieval
returns no documents, as for the tenant-membership scanner case, the evidence
inputs are identical.

The bundle contains methods, route templates, normalized request and response
field names, observation and operation references, the two constructed
dependency records, and retrieved general security guidance. It excludes
ground-truth labels, profile or contract inputs, target origin, raw request or
response bodies, and credential values. Gemini receives JSON mode without a
provider-side response schema. Detailed response validation remains local.
The recorded run used a 120-second request timeout and zero retries.

The runner keeps provider rejection, network failure, invalid JSON, local
schema failure, semantic failure, and completed model responses separate.
Model abstentions are completed responses labeled `unknown`, and are scored
with the direction-level and case-level metrics above. Provider and response
failures are excluded from label scores and reported separately. This corpus
can assess evidence interpretation on its current cases. Additional
independently captured positive and negative application workflows are still
required before making generalization claims.
