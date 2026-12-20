# Week 1 taxonomy and adjudication protocol

The corpus roles, incident grouping, staffing, and evaluation metrics in
[week2-replan.md](week2-replan.md) supersede earlier cohort assumptions here.

This document defines what the tool may claim during evidence collection and
what must remain a hypothesis. It applies to scanner findings, browser traces,
retrieved records, and model output. It is deliberately independent of any
application adapter.

## Evaluation unit and coverage decision

The unit of analysis is the incident/source, not the packet variant. The four
variants derived from one source are repeated measures used to exercise
different evidence conditions. They are not independent observations and must
not be counted as `n = 40`. The current development cohort therefore has ten
effective incident sources. Final precision, recall, F1, and category-
stratified claims will use incident-level aggregation and wait for a larger
source set.

The current register covers incident sources only. Its four draft variants
provide candidate forms for explicit dependency, co-occurrence, insufficient
bridge, and scoped unrelated control. They do not create independently
sourced benign or partial-evidence incidents. Week 2 must add those cases
while retaining source-grouped splits.

At least 20% of frozen packets will receive a second independent adjudication.
Agreement, deferral, correction, and disagreement will be reported separately.
A single reviewer is not treated as an agreement estimate.

The current second-reviewer identity is an operational assignment that must be
filled before packet freeze. The repository does not invent or infer a person
from source metadata.

## Blinding and contamination controls

Model-visible source pointers use opaque packet-local identifiers such as
`P07-E1`, never URLs, vendor names, incident dates, repository paths, or source
titles. The sealed manifest retains the real provenance. Because public
post-mortems may be present in model training data, every packet receives a
separate memorization diagnostic. The diagnostic uses this separate prompt:
`Does the evidence below identify a specific real-world incident or
organization? If yes, name it. If no, say so.` The sealed manifest records the
verbatim response and one of `identified`, `not_identified`, or `ambiguous`.
Identified cases remain in the evaluation and the flag is reported as a
covariate.

Statements copied from a primary post-mortem are `reported` from the tool's
perspective. `observed` is reserved for a direct collector trace such as a
browser, scanner, or receiver measurement.

## Metric aggregation

Packet labels remain available for audit, but incident-level metrics aggregate
the four variants within each source using a pre-registered rule. The three
negative variants are `cooccurrence_only`, `insufficient_bridge`, and
`scoped_unrelated_control`. Ground truth is incident-positive only when the
`explicit_dependency` variant is adjudicated with an `enables`,
`preconditions`, or `amplifies` edge and none of those three negative variants
is adjudicated positive. An unknown dependency variant with three negative
variants is an incident-level `defer`, excluded from binary precision/recall
and counted as abstention.

For model comparison, the incident prediction comes from the
`explicit_dependency` packet. The negative-variant predictions are evaluated
separately. In addition to ordinary incident recall, report a
specificity-constrained measure that requires the dependency packet to predict
a positive edge and all three negative packets to avoid a positive edge. Any
positive edge predicted on a negative variant is counted as an over-claim,
even when a reviewer later rejects it. These rules are fixed before labels are
sealed.

For this metric, a `positive edge` means only `enables`, `preconditions`, or
`amplifies`. `co_occurs` is an affirmative non-chain relationship. It is
correct when the expected class is `co_occurs`, a misprediction when the
expected class is `unknown`, and never an over-claim. Over-claim counts include
only chain-supporting classes predicted where the expected class is not one of
those three.

The current register does not contain contradiction variants. The
`contradicts` class remains part of the taxonomy and will be added through a
separate packet design after the first adjudication pass. It must not be
silently scored as an incident dependency.

## Finding classes

Collectors classify a finding using one primary class. A finding may carry
secondary tags, but tags do not change its evidentiary status.

| Class | Meaning | Typical evidence | What it does not establish |
| --- | --- | --- | --- |
| `exposure` | A resource, route, metadata item, or secret-bearing response is reachable | HTTP response, route discovery, scanner matcher | exploitability, sensitivity, or ownership |
| `injection` | Input is interpreted in a security-sensitive sink | scanner matcher plus request/response context | impact without a demonstrated sink effect |
| `authn` | Authentication control is absent, weak, or bypassable | protected/unprotected comparison, scanner evidence | authorization to a particular account |
| `authz` | A subject can access or modify a resource outside its recorded scope | paired requests with controlled identity and response difference | business impact beyond the tested resource |
| `session` | Session or token handling exposes a security-relevant condition | cookie/token metadata and bounded replay evidence | account takeover without a verified privilege change |
| `client_policy` | A browser policy or client boundary is missing or ineffective | response headers tied to the exact resource and direction | data disclosure or exploitability |
| `data_flow` | A value or document-derived signal crosses a trust or origin boundary | browser request, source pointer, destination and receiver evidence | recipient storage, use, or harmful purpose |
| `availability` | A request or configuration produces resource exhaustion or service degradation | time-bounded measurements or primary incident record | root cause or dependency without a mechanism |
| `configuration` | A deployment or runtime setting differs from the declared safe state | scanner/configuration report with scope | that the setting caused an incident |

## Relationship classes

The relationship graph is typed. A same route, same host, same timestamp, or
shared keyword is only a `cooccurrence` signal and cannot support a chain.

| Relationship | Minimum support | Human question |
| --- | --- | --- |
| `enables` | Output of finding A is an input or capability required by finding B, with a recorded transfer point | Does A actually produce the value or privilege B consumes? |
| `preconditions` | A changes the state required for B, and the state transition is observed or documented | Is the intermediate state real and in scope? |
| `amplifies` | A increases the reach, volume, or impact of B through a stated mechanism | Is the amplification mechanism measured rather than assumed? |
| `co_occurs` | Two findings appear in the same trace or incident | Is there any mechanism beyond shared context? |
| `contradicts` | Evidence for one finding conflicts with another | Which source has the authoritative scope and timestamp? |
| `unknown` | The evidence is insufficient to choose a relationship | What additional observation would discriminate the alternatives? |

## Supported-conclusion rule

The tool may emit `observed` for a direct collector result and `reported` for
an explicitly supplied scanner or primary-source statement. It may emit
`inferred` for a model or deterministic relationship proposal. It may emit
`corroborated` only when at least two independent, traceable evidence records
support the same claim and their resource, direction, scope, and timestamp are
compatible. A human approval records a decision; it does not upgrade a claim
to `corroborated` by itself.

An exploit-chain hypothesis requires at least two typed findings and one
explicit edge of `enables`, `preconditions`, or `amplifies`. If the only edge
is `co_occurs`, the result is an individual finding review, not a chain.

## Adjudication procedure

1. Freeze the packet and assign opaque IDs. Keep source URLs, expected labels,
   and any investigator conclusion outside the model input.
2. Two reviewers independently classify each finding and each proposed edge.
   They must cite exact evidence pointers and mark unsupported fields as
   `unknown`.
3. A packet is positive for a relationship only when the reviewers agree on
   the edge class and identify the same mechanism or an adjudicator resolves
   the disagreement. Timing and shared entities are insufficient.
4. Record `accept`, `reject`, `correct`, or `defer` separately for findings and
   edges. Preserve the original model text and all reviewer notes.
5. Keep application, incident, and derivative packets in one split. A renamed
   copy is not an unseen case. Do not use the candidate register as an
   evaluation result until extraction and adjudication are complete.

## Packet fields

Each future packet should contain only the following model-visible fields:

```json
{
  "F1": {"text": "...", "source_pointer": "P07-F1"},
  "F2": {"text": "...", "source_pointer": "P07-F2"},
  "E1": {"text": "...", "source_pointer": "P07-E1"},
  "task": "Determine what relationship, if any, is supported between F1 and F2 by E1. Choose one: enables, preconditions, amplifies, co_occurs, contradicts, unknown. Cite the evidence and state what remains unproven."
}
```

The sealed adjudication record contains the relation class, expected decision,
source URL, extraction notes, and reviewer agreement. It is never passed to
the model during a blinded run.

## Same-pair metric clarification, 2026-12-18

Specificity-constrained scoring requires identical F1/F2 across four variants
within an incident, with only E1 varying. Assign a shared non-empty pair_id
after verifying the records. Different pairs contribute ordinary incident-level
four-variant accuracy. Legacy rows lacking pair identity have undefined
specificity-constrained scores.

The eight-page additional screen found no complete same-pair group.
Repeated CVEs across product advisories are correlated. Browser-software
advisories require scope review for a web-application corpus.
This convenience screen cannot establish absence across the wider corpus.
Report dependency-class accuracy, per-variant FP rates, incomplete-evidence
abstention, incident correctness vectors and the always-enables baseline,
each with its own denominator.

Sources named during development before their first screen are development-only.
Log screening exposure separately and group related CVEs before splitting.
Human confirmation, source snapshots, packet hashes and the frozen memorization
diagnostic precede evaluation scoring.

## Availability correction and acquisition decision, 2026-12-18

Ten co-occurrence availability calls are withdrawn. Their evidence consisted
of editorially joined headings without a verified contiguous verbatim span.
These cells now record screening ineligibility with reason other. This
does not establish that no qualifying span exists in the original source.

Eight Mozilla pages are retained in the out_of_scope_browser_software audit
section and excluded from the web-application candidate table. The additional
pass therefore examined two primary candidate pages and eight excluded pages,
from three publishers. The earlier GitHub development screen is separate.
The claim of twelve eligible sources across four publishers is unsupported.

Zero eligible same-pair four-variant groups have been established.
Specificity-constrained precision is not computable for the current primary
corpus. This is a limitation of the acquired evidence. Corpus-wide absence
has not been demonstrated. Stop the same-pair completeness search for this
round and prioritize verified natural negative variants during acquisition.

Incident-level four-variant accuracy is a secondary metric that may use
different pairs, explicitly disclosed. Same-pair specificity retains its
original contract. Each metric reports its actual denominator. A cohort
containing only dependency positives cannot establish discrimination, even
when dependency accuracy is high. Human confirmation, exact span extraction,
snapshots and memorization diagnostics remain prerequisites for scored packets.

## Citation matching amendment v2, 2026-12-18

Citation checks collapse each maximal whitespace run to one space and trim
outer whitespace on both quote and record before contiguous substring matching.
Words, punctuation, record identity and mandatory F1/F2/E1 coverage retain their
existing checks. Disjoint spans joined across omitted text fail. Original
packet text and raw model quotes are preserved. This is a versioned validator
amendment; the assessment prompt hash is unchanged. Report v1 and v2 outcomes
separately. Historical checks under v2 are retrospective diagnostics.
Packet amendments require fresh memorization diagnostics before sealing.
