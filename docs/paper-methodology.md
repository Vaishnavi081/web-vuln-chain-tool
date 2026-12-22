# Methodology

## Evaluation unit and evidence contract

The unit of analysis is an incident or source document. Each source can yield
four related packet variants, but those variants are repeated measurements and
are not independent observations. A packet contains exactly three strings:
`F1`, `F2`, and `E1`. `F1` and `F2` are bounded finding excerpts; `E1` is the
evidence span from which a relationship must be assessed. The packet retains
source provenance, extraction offsets, packet hashes, prompt hashes, and the
original model response.

The relationship task asks whether the supplied evidence supports one of six
classes: `enables`, `preconditions`, `amplifies`, `co_occurs`, `contradicts`, or
`unknown`. A positive dependency class requires a documented transfer point or
state transition. `co_occurs` records an affirmative relationship without a
chain claim. `unknown` is the required outcome when the evidence does not meet
the minimum support rule.

The finding taxonomy has nine primary classes:

| Class | What it establishes | What it does not establish |
| --- | --- | --- |
| `exposure` | A resource, route, metadata item, or secret-bearing response is reachable | exploitability, sensitivity, or ownership |
| `injection` | Input is interpreted in a security-sensitive sink | impact without a demonstrated sink effect |
| `authn` | Authentication is absent, weak, or bypassable | authorization to a particular account |
| `authz` | A subject accesses or modifies a resource outside its recorded scope | business impact beyond the tested resource |
| `session` | Session or token handling exposes a security-relevant condition | account takeover without verified privilege change |
| `client_policy` | A browser policy or client boundary is missing or ineffective | data disclosure or exploitability |
| `data_flow` | A value crosses a trust or origin boundary | recipient storage, use, or harmful purpose |
| `availability` | A request or configuration produces exhaustion or degradation | root cause or dependency without a mechanism |
| `configuration` | A deployment or runtime setting differs from the declared safe state | that the setting caused an incident |

## Four-variant protocol

Each source pair is represented by four variants:

| Variant | Evidence construction | Expected class rule |
| --- | --- | --- |
| `explicit_dependency` | The source documents a mechanism connecting the two findings. | One of `enables`, `preconditions`, or `amplifies`. |
| `cooccurrence_only` | Both findings occur in the same source, without a transfer mechanism. | `co_occurs`. |
| `insufficient_bridge` | The source suggests a connection but omits the transfer point or state transition. | `unknown` specifically. |
| `scoped_unrelated_control` | The source explicitly separates the findings' scopes or mechanisms. | `unknown` specifically unless adjudication records a control class. |

The four variants are grouped by source before scoring. An incident is positive
only when its explicit dependency is adjudicated as a positive dependency and
the three negative variants are not adjudicated positive. A positive prediction
on a negative variant is recorded as an over-claim, even if a later reviewer
rejects it.

Availability is screened before packet writing. A source missing any required
variant is excluded from specificity-constrained scoring; each metric reports
its own eligible source denominator. The current corpus has no complete
same-pair four-variant group.

## Frozen assessment and citation validation

The assessment prompt is frozen and identified by SHA-256. Model-visible source
identifiers are opaque packet-local IDs. The prompt requires exact non-empty
substrings from `F1`, `F2`, and `E1`, together with an explanation of what the
evidence leaves unproven. The citation validator checks record identity,
required coverage, and contiguous text. Version 2 collapses whitespace runs
before comparison but still rejects omitted intervening words. Earlier version
1 outcomes remain preserved; retrospective version 2 rechecks are diagnostic
only.

The citation-coverage rule for the Django follow-up was recorded after the
initial citation failures surfaced. It is disclosed as a post-hoc scoring
decision, not original pre-registration; all failed attempts remain preserved
and excluded from scored accuracy.

Citation-invalid responses remain in the provenance record and are not counted
as classification accuracy. This separates the model's relationship proposal
from the protocol requirement that the proposal be auditable.

## Human adjudication and contamination diagnostic

Human review is append-only and preserves the original model text. A reviewer
may accept, reject, correct, or defer a finding or proposed relationship. The
review records the decision, notes, reviewer identity or role, and packet hash.
The current pilot uses a single-authority design; it does not claim inter-rater
agreement.

Each packet also receives a separate memorization diagnostic asking whether the
evidence identifies a specific real-world incident or organization. The result
is one of `identified`, `not_identified`, or `ambiguous`. Identification is a
reported covariate and does not establish that the model memorized the source.

## Baseline and decision records

The pilot retains an always-`enables` baseline to expose the cost of treating
every pair as a dependency. Selection and scoring decisions are recorded in
the candidate register and follow-up plan. The register distinguishes
development packets, screened sources, held-out candidates, citation-valid
assessments, adjudication state, and sealed results. It does not convert a
missing assessment or pending review into a score.

## Candidate graph

Saved scanner exports are normalized into typed finding nodes. The graph emits
`shares_asset` and `shares_parameter` co-occurrence edges, class-based
hypothesis edges such as authentication to authorization, and exact annotated
`capability_transfer` edges. Every hypothesis edge requires edge-specific E1
evidence and human review before it can be accepted. Candidate paths are
labelled `candidate`; no graph traversal emits `enables`, verifies a chain, or
calls an LLM.

Capability annotations compare the exact `(object_type, identity, name)` tuple
of a produced capability with a consumer precondition. Shared host, URL, class,
or path is not a capability match. The offline graph accepts an explicit
capability terminal goal. The later Basket IDOR positive-control replay uses
exact capability composition through `search_finding_chains`, with
case-specific annotations authored after the E1 result was known. This is
separate from the paper's relationship-assessment metrics.
