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

## Next experiment boundary

The v3 labels are frozen for an exploratory paired Gemini comparison. The
runner is
[`benchmarking/privilege_semantic_directional_v3_eval.py`](../benchmarking/privilege_semantic_directional_v3_eval.py).
Its prepared Gemini request bundle is
[`payload-review/gemini-directional-v3.json`](../data/privilege_semantics_v3/payload-review/gemini-directional-v3.json).
Its SHA-256 is `9d8a592480cd328c5c96289eeb0b7c5f7dab92de5911fcda8b798517b46c56f2`.
It contains 20 requests, one AI-only and one AI-plus-RAG request for each of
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
External execution requires approval of the bundle's exact SHA-256.

The runner keeps provider rejection, network failure, invalid JSON, local
schema failure, semantic failure, and completed model responses separate.
Model abstentions are completed responses labeled `unknown`, and are scored
with the direction-level and case-level metrics above. Provider and response
failures are excluded from label scores and reported separately. This corpus
can assess evidence interpretation on its current cases. Additional
independently captured positive and negative application workflows are still
required before making generalization claims.
