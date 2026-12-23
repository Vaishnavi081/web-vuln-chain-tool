# Phase 11 semantic discovery experiment

This experiment compares the frozen v2.2 passive dependency engine with Gemini
and Groq on six synthetic HAR cases. Development and holdout labels are stored
in separate files under `data/ai_discovery_v1/`. The benchmark records a SHA-256
digest of each generated HAR and of the label manifest. The v2.2 rules are
unchanged.

Run the offline comparison with `python -m benchmarking.ai_semantic_discovery_eval
--split development --mode ai_only --provider gemini -o NEW_REPORT.json`.
The same command supports `combined`, `groq`, and `holdout`. Each provider call
uses its configured API key. Existing report paths are never overwritten.

The AI-only input includes operation metadata, recorded temporal neighborhoods,
and ambiguous correlation records. It excludes deterministic dependency
candidate suggestions. The combined input includes those candidates. Both
conditions use the same underlying HAR. The result stores the provider, model,
prompt version, input hashes, coverage counts, latency, error codes, proposals,
and deterministic verification states. The evaluation has an additional local
exact value handoff check for labelled pairs. It reads the synthetic case values
only while scoring and does not send them to the model or save them in reports.

## First live results

Prompt v1.2 was frozen after development format fixes. The first holdout pass
used that prompt. Results below count a proposed operation pair as correct only
when it matches the prewritten label. A structurally valid proposal remains an
inference. The independent exact handoff check confirms the labelled query and
form handoffs in the synthetic cases.

| Split and condition | Provider | Additional correct | Additional false positives | Model failures |
| --- | --- | ---: | ---: | ---: |
| Development, AI-only | Gemini | 2 | 1 | 0 |
| Development, AI-only | Groq | 1 | 1 | 1 |
| Development, combined | Gemini | 2 | 0 | 1 |
| Development, combined | Groq | 0 | 2 | 1 |
| Holdout, AI-only | Gemini | 1 | 1 | 1 |
| Holdout, AI-only | Groq | 0 | 2 | 0 |
| Holdout, combined | Gemini | 0 | 2 | 1 |
| Holdout, combined | Groq | 0 | 1 | 2 |

The holdout baseline found one of two labelled relationships. Gemini AI-only
proposed the missing pair in the three stage case. Its combined condition did
not recover that pair. The holdout has now been inspected and must not be
treated as blind for future prompt changes.

After the first pass, we corrected AI-only input construction so ambiguous
correlation records are visible to the model. Prompt v1.3 development reruns
recovered two additional labelled pairs with Gemini and one with Groq. Gemini
had zero additional false positives and one invalid response. Groq had two
additional false positives and one invalid response. These are development
results. The v1.2 holdout reports remain the original holdout pass and are not
results for the corrected v1.3 input.

The cases are small and synthetic. The model did not see query or form values,
so its recovered pairs were based on operation metadata and temporal context.
Ground truth and the local exact handoff check support those pairs in this
fixture, while Phase 10 verification marks their evidence support as
`not_established` because v2.2 has no matching deterministic edge. A proposal
on a new capture would need independent evidence review. Provider errors and
invalid IDs are counted as failures. API cost is unknown because the adapters
do not record usage or billing data. The optional live smoke tests check
provider response compatibility and are excluded from ordinary CI.
