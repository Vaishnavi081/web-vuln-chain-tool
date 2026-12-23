# Phase 11.1 corrected input evaluation

The corrected input builder was frozen at prompt version
`semantic-discovery-v1.3`. A new eight case synthetic holdout was written and
labelled before model calls. Its manifest SHA-256 is
`65278aeaff949c300d7225f24565196252f2c5ff81b67a1dca2e6eeac8bd6230`.
It includes familiar and unfamiliar handoffs, a three stage chain, repeated
values, temporal overlap, and negative cases. There is one case per category.
That is too small for general performance estimates. The HAR importer does not
provide principal or session references for these fixtures, so this holdout
does not measure incompatible principal contexts.

Each provider was run once on the same holdout in AI-only mode. The existing
v2.2 engine found two of five labelled relationships. Its precision was 1.0
and recall was 0.4 in this set.

| Measure | Gemini | Groq |
| --- | ---: | ---: |
| Additional correct pairs | 2 | 2 |
| Additional false positive pairs | 2 | 1 |
| Previously missed pairs recovered | 2 | 2 |
| Combined precision | 0.67 | 0.80 |
| Combined recall | 0.80 | 0.80 |
| Valid structured responses | 4/8 | 3/8 |
| Invalid structured responses | 4 | 1 |
| Provider failures | 0 | 4 |
| Negative cases with a false proposal | 2/4 | 1/4 |
| Input truncation | 0/8 | 0/8 |

The two additional correct pairs from each provider passed a separate exact
value handoff check in the local synthetic evidence. The model did not receive
the correlated values. Phase 10 verification still marks those proposals as
inferred because the deterministic engine has no corresponding dependency
edge. A label match does not validate every phrase in a model explanation.

The saved [Gemini report](../reports/evaluation/phase11-corrected-gemini-ai-only.json)
and [Groq report](../reports/evaluation/phase11-corrected-groq-ai-only.json)
retain case IDs, evidence and input digests, output digests for returned text,
model identifiers, prompt version, verification outcomes, and error codes.
Raw model responses are not retained. API cost is unknown. Invalid responses
are counted separately from provider failures. Abstention is calculated only
from valid completed responses. Neither provider abstained on a completed
case in this run.

## Earlier Groq false positives

In the corrected development run, Groq proposed two edges in a case with two
possible producers of the same value. Its explanations treated an ambiguous
correlation as a directed dependency and also described a producer role for a
consumer operation that the evidence did not establish. All three observations
were present in the input, so grouping omission was not the cause. This is an
inference from value reuse and temporal order that exceeded the evidence.
The verifier kept these proposals inferred, and evaluation counted them as
false positives. No prompt was changed in response to this inspection before
the new holdout run.

These results show useful additional proposals on controlled fixtures and a
substantial response reliability problem. They do not establish accuracy on
independently captured applications. The earlier v1.2 holdout belongs to the
original input version and is not combined with this corrected input result.
