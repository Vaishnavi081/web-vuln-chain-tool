# Phase 11.3: Evidence gated AI discovery

The model still proposes workflow dependencies. A local gate now records a separate decision for each proposed operation pair: `supported`, `unresolved`, `rejected`, or `invalid`. Only structurally valid proposals with a `supported` gate decision enter `gated_pairs`. Original proposals, structural verification, and gate decisions remain in the case report. The deterministic v2.2 engine and its outputs are unchanged.

The gate requires cited producer and consumer observations, exact response to request value recurrence, and producer completion before consumer start. A competing producer makes direction unresolved unless the selected producer and consumer share complete recorded principal and session references and all competing producers have complete, different references. Missing timing and overlap are unresolved. Absent exact recurrence is rejected. Unknown operations or uncited endpoints are invalid. Cross principal handoffs remain eligible when the observed value and timing support them; the context difference is retained.

`supported` means an exact, unambiguous temporal handoff is present in the capture. It does **not** prove a causal application dependency, resource identity, authorization, or exploitability. The deliberate `gate_repeated_unrelated` case has the same observable handoff but no labelled dependency. The gate would accept a well formed proposal for that case. This limits what a deterministic value gate can establish.

## Frozen synthetic holdout

The eight case manifest is [evidence_gate_holdout.json](../data/ai_discovery_v1/evidence_gate_holdout.json), SHA-256 `0e9b8d416dab414950add981b3f30d5968112a040c66107e5e5ac3f035f4a441`. It was created before the provider runs and was not changed after them. Cases cover unique handoff, indistinguishable producers, context resolved producers, overlap, cross principal handoff, unrelated repeated value, unknown context, and missing timing. Malformed JSON, incomplete proposals, and uncited endpoint tests are exercised with local provider fixtures in [test_ai_evidence_gate.py](../tests/test_ai_evidence_gate.py). Fixture tests are separate from live provider response counts.

The reports are [Gemini](../data/ai_discovery_v1/evidence_gate_holdout_gemini_report.json) and [Groq](../data/ai_discovery_v1/evidence_gate_holdout_groq_report.json). Both use AI only mode, one attempt per case, and the same frozen manifest.

| Metric | Gemini | Groq |
| --- | ---: | ---: |
| Labelled pairs | 4 | 4 |
| Valid responses / 8 | 4 | 2 |
| Invalid responses | 4 | 3 |
| Provider failures | 0 | 3 |
| Correct raw proposals | 3 | 1 |
| Raw false positives | 1 | 1 |
| Correct gated pairs | 3 | 1 |
| Gated false positives | 0 | 0 |
| Correct gated abstentions on negative cases with valid responses | 1 | 1 |
| Gated unresolved proposal pairs | 1 | 1 |

Both providers proposed the overlapping pair in a valid response, and the gate left it unresolved. The other negative cases did not produce valid live proposals, so zero gated false positives cannot establish a reliable false positive rate. In particular, the unrelated repeated value case remains a known failure mode if a model proposes it. `INVALID_ID` accounts for all invalid responses. Groq's three provider failures were reported as `transient_http_error`. No provider or prompt changes were made after seeing the holdout.

Correct and incorrect abstentions are counted only for completed responses. Invalid responses and provider failures remain separate; they are never credited as abstentions. This phase shows the gate can control observed timing ambiguity while preserving several additional labelled discoveries, but it does not establish dependable semantic discovery or justify RAG integration.

Run: `python -m benchmarking.ai_semantic_discovery_eval --split evidence_gate_holdout --mode ai_only --provider gemini` (or `groq`).
