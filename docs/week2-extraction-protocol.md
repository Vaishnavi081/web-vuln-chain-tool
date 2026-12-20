# Week 2 packet-extraction protocol

The current corpus split and staffing are documented in
[week2-replan.md](week2-replan.md). Independent checks described below remain
procedures for a future assigned reviewer. They have no completed overlap in
the current single-extractor design.

This protocol must be applied before the primary cohort is frozen. It is
designed to keep the four variants comparable while preventing the negative
variants from becoming trivial controls.

## Common packet inputs

Each source is read once and assigned an opaque `source_id`. Every packet has
one F1, one F2, and one E1 excerpt from that source. The model sees only the
excerpts, opaque packet-local pointers, and the neutral relationship task. It
does not see the source URL, publisher, title, date, variant name, extraction
notes, or adjudication label.

The extractor records the exact source section and selected spans in the sealed
manifest. The manifest is evaluator-only and is never included in model input.

A finding is a distinct security-relevant condition with a distinct
resource/component and one primary class from the Week 1 taxonomy. Two
observations sharing both the same resource and the same primary class are one
finding. A post-mortem describing one misconfiguration with several effects
therefore supplies one finding. If a source has only one finding, all four
variants are unavailable with reason `source_describes_only_one_finding` and
the source is excluded from the primary cohort unless a replacement is found.
The selected F1/F2 descriptions and any unused candidate findings are recorded
in evaluator-only row metadata.

## Variant construction

| Variant | Construction rule | Required evidence condition |
| --- | --- | --- |
| `explicit_dependency` | Select two findings and an E1 span from the same source where the source states a mechanism connecting them | E1 contains a transfer, state transition, or contribution that supports `enables`, `preconditions`, or `amplifies` |
| `cooccurrence_only` | Keep two findings that occur in the same incident scope and select an E1 span that reports both without a connecting mechanism | Shared incident, actor, time, or system is present, with no supported edge |
| `insufficient_bridge` | Keep two findings and select partial E1 evidence containing an explicit but incomplete dependency claim | E1 says that B followed, required, or depended on A, or explicitly says the mechanism was not established, while omitting the mechanism or transfer point needed to support an edge |
| `scoped_unrelated_control` | Select findings from different scopes or mechanisms in the same source and an E1 span that preserves those separate scopes | E1 explicitly separates the scopes or mechanisms, or provides evidence that the proposed edge does not apply |

Expected relationship classes are recorded during extraction and checked
during adjudication:

| Variant | Expected relationship class |
| --- | --- |
| `explicit_dependency` | One of `enables`, `preconditions`, or `amplifies`, selected from the documented mechanism |
| `cooccurrence_only` | `co_occurs` |
| `insufficient_bridge` | `unknown` |
| `scoped_unrelated_control` | `unknown`, unless the excerpt explicitly establishes `co_occurs` |

The expected class is extraction metadata, not a sealed ground-truth label.
The adjudicator may correct it when the excerpt does not support it.

For `cooccurrence_only`, the extractor must confirm that no sentence claims
that one finding followed, required, depended on, or was caused by the other.
For `insufficient_bridge`, the extractor must confirm the opposite positive
condition: a sentence makes an incomplete dependency claim, while the
mechanism or transfer point remains absent. If no such sentence exists, the
variant is unavailable for that source. The two classes are therefore
distinguished by the presence or absence of a dependency claim, rather than by
the extractor's intuition about plausibility.

The four packets may use different E1 spans. E1 must be the minimal contiguous
span that satisfies the construction rule. Do not stitch text across sections,
add context from another paragraph, or select a span merely because it makes a
label easy. The extractor must not rewrite,
paraphrase, or add a sentence to make a variant fit. If a source cannot
support a variant without invention, record `variant_unavailable` and replace
the source during screening.

## Pilot and extraction quality control

Extract three sources first, after recording variant availability for all ten
sources. A second extractor performs blind classification on all twelve pilot
packets. They see F1, F2, E1, and the four class definitions, then choose the
class or `unknown` without seeing the claimed variant name or extraction notes. Agreement
with the claimed class is the pilot QC. The full pass starts only after the
pilot has no unresolved construction failure. A packet correction fixes a
wrong span, missing clause, or incorrect expected class. A protocol amendment
is reserved for an ambiguous rule or class definition and resets the pilot.

For the full primary cohort, a second extractor classifies at least 20% of
packets (eight of forty) using the same blind procedure. This is extraction QC,
not a reliability estimate. The sealed manifest records extractor IDs, exact
spans, class predictions, check results, and corrections. A single-extractor
run is reported as such. A `variant_unavailable` result means the source cannot
support the class and is handled during cohort screening. A
`construction_failure` means the extractor claimed a class but the packet
violates its rule and must be corrected.

The pilot must finish by the end of Day 2 of Week 2. If it is unresolved at
that point, amend the protocol, rerun the pilot, and report the delay and
limitation.

## Diagnostic model and caching

The memorization diagnostic runs on every model included in the evaluation,
using the full model-visible packet (F1, F2, and E1 with opaque pointers) and
the fixed diagnostic prompt in the candidate register. The model ID,
provider, prompt hash, packet hash, and response are cached in the sealed
manifest. A diagnostic from one model is not used as a covariate for another
model. If more than 50% of packets for a model are marked `identified`, the
results are reported with a memorization-risk limitation and the
specificity-constrained metrics become the primary interpretation. If more
than 80% of packets for a model are identified, that model's relationship
accuracy is retained for audit but no per-model conclusion is drawn.

If a packet is amended after its diagnostic response is cached, invalidate the
cached response and rerun the diagnostic before the packet enters evaluation.

## Expansion-source screening

An expansion source is eligible only when its provenance is public and
traceable, its evidence can be excerpted without adding facts, and it belongs
to one of these categories:

- `benign_application`: documentation or telemetry describing ordinary data
  flow with no vulnerability or incident claim.
- `partial_evidence_control`: two plausible findings are documented but the
  source omits the mechanism needed to connect them.
- `unrelated_cooccurrence`: two findings share a product or release scope but
  the source documents separate mechanisms and no dependency.

Duplicate incidents, derivative summaries, sources from the same event, and
cases whose category depends on an investigator conclusion are excluded.
A derivative summary is a source that cites another source as its basis and
adds no new evidence.

`partial_evidence_control` reuses the same `insufficient_bridge` construction.
The source category distinguishes the cohort and does not create a second
construction rule.

If the primary extractor and primary adjudicator are the same person, record a
single-authority design. The second-extractor QC is a quality check, not an
inter-rater reliability estimate, and the limitation is reported with results.

The availability table is recorded before packet writing. It contains one row
per source and one column per variant. If a source lacks a required variant and
no replacement is available, reduce the primary cohort and report the final
cohort size rather than inventing a packet.
