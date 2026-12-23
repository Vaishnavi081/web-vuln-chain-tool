# Phase 11.4: Causal evidence and gate reliability

This phase narrows what the AI evidence gate claims. A matching value in a HAR is `value_recurrence`; valid ordering raises it to `temporal_handoff`. Neither level is accepted as an application dependency. A matching entry in the local [fixture API specifications](../data/ai_discovery_v1/fixture_api_specs.json) can raise it to `structural_dependency` with `documented` provenance. A controlled `resource_lookup` fixture compares normal lookup with a varied reference and can raise a synthetic case to `causal_dependency` with `controlled` provenance. Controlled verification is disabled by default in the gate API and enabled only in the synthetic evaluation harness. No production traffic is assigned causal status.

The gate records producer and consumer locations, competing producer count, candidate location pairs, capture recurrence, context relation, evidence level, and decision reasons. It never infers resource identity from a value's UUID or numeric appearance; one occurrence pair is labelled `uniqueness_unknown`. The controlled fixture trace records normal and varied outcomes without exporting the reference value. Competing producers stay unresolved unless complete recorded contexts distinguish them and independent support matches the selected producer. A shared value with unrelated fields, including `causal_unrelated`, stays unresolved. Reverse direction is rejected; overlap and unknown timing remain unresolved. Raw model proposals are retained separately. The deterministic v2.2 engine and the two existing security-chain families were not changed.

## Fresh holdout

The [eight-case manifest](../data/ai_discovery_v1/causal_gate_holdout.json) was frozen before provider calls (SHA-256 `2d501171124c08c0dd819929ab64bdc8a2070cf117048dc82bcb4ac32973ed7e`). It covers a controlled unique reference, indistinguishable producers, context and controlled evidence resolving repeated producers, overlap, a documented cross-principal handoff, unrelated repeated value, documented handoff with unknown context, and unknown timing. Malformed and incomplete proposals are tested separately with local provider fixtures. The live reports are [Gemini](../data/ai_discovery_v1/causal_gate_holdout_gemini_report.json) and [Groq](../data/ai_discovery_v1/causal_gate_holdout_groq_report.json).

| Metric | Gemini | Groq |
| --- | ---: | ---: |
| Labelled pairs | 4 | 4 |
| Valid responses / 8 | 2 | 0 |
| Invalid responses | 6 | 4 |
| Provider failures | 0 | 4 |
| True pairs proposed | 2 | 0 |
| True proposals retained by gate | 2 | 0 |
| True proposals filtered by gate | 0 | 0 |
| Labelled pairs not proposed | 2 | 4 |
| Gated false positives | 0 | 0 |

The two valid Gemini responses identified documented structural relationships. They were the cross-principal and unknown-context cases. Neither provider returned a valid response on the unrelated repeated-value case, so the live run cannot establish its false-positive rate. Local gate tests show that such a proposal remains unresolved. The controlled causal cases also lacked valid provider output, so causal retention was verified locally but not measured in the live provider run.

After the provider runs, fixture documentation validation and non-decision trace fields were tightened. Replaying both valid Gemini proposals against the final gate produced the same accepted pairs; no new provider call or holdout tuning was used.

All invalid responses failed strict schema validation because `evidence_refs` contained an invalid ID. Groq's provider failures were `transient_http_error`. These results are kept separate from abstentions. The benchmark used zero retries to expose first-attempt reliability. The provider adapters support bounded retries for transient HTTP or network failures when configured; malformed model output is never repaired or credited as a valid original response. Empty provider responses now have a distinct `empty_response` code.

This holdout does not establish dependable AI semantic discovery. The gate expresses the evidence boundary more accurately, but provider validity and local fixture coverage remain limiting factors. RAG and additional security-chain families remain out of scope.
