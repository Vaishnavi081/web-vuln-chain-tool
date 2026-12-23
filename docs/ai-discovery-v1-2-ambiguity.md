# Phase 11.2 ambiguity and abstention experiment

This six case synthetic development set adds repeated producers, temporal
overlap, missing timestamps, a legitimate handoff across distinct principals,
an unknown principal handoff, and unrelated operations across principals.
Principal and session references are attached as evaluation metadata after HAR
import, because the HAR importer does not infer them. The v2.2 dependency
matcher remains unchanged.

The first provider runs used prompt `semantic-discovery-v1.3` and kept Gemini
and Groq results separate.

| Result | Gemini | Groq |
| --- | ---: | ---: |
| Correct labelled pairs | 2 | 1 |
| False positive pairs | 1 | 3 |
| Correct abstentions on four negative cases | 0 | 0 |
| Incorrect abstentions on two positive cases | 0 | 0 |
| Invalid responses | 3 | 1 |
| Provider failures | 0 | 2 |

Gemini's three invalid responses occurred on the repeated producer, overlap,
and missing timing cases. These are formatting failures and do not count as
abstentions. Groq proposed two edges in the repeated producer case and one
edge in the overlap case. Those proposals were counted as false positives.
Its missing timing case returned an invalid response. Neither provider showed
correct abstention on this set.

Both providers recovered the unknown context handoff, identified as
`GT-amb_unknown_context-0-1`. Gemini also recovered the legitimate handoff
across distinct principals, `GT-amb_distinct_context-0-1`. That relationship
does not establish shared ownership or an authorization failure. The exact
handoff checker supported both labelled pairs in this synthetic fixture.

The [Gemini report](../reports/evaluation/phase11-2-gemini-ambiguity.json) and
[Groq report](../reports/evaluation/phase11-2-groq-ambiguity.json) preserve
case IDs, operation pairs, ground truth IDs, input and output digests, model
and prompt identifiers, verification outcomes, and response failures. Raw
model responses are not saved.

The earlier Groq false positives and these results point to overinterpretation
of ambiguous recurrence and temporal order. The verifier keeps such proposals
inferred, while the labelled evaluation counts them as incorrect. This set is
small and synthetic. It tests abstention behavior, not real application
performance. It gives no basis to promote AI proposals into the main pipeline.
