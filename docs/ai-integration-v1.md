# AI Integration v1 and Boundary Hardening

The `ai/` package provides an opt-in semantic reasoning pass over normalized
application evidence. It has its own Gemini and Groq adapters and does not
change the deterministic dependency engine.

## Input preparation

`build_reasoning_input()` creates a bounded input from normalized operations,
field names, opaque observation and context references, deterministic
dependency candidates, correlation records, resource relationship evidence,
and optional documentation summaries. It groups operations only through
recorded dependency links, correlation participants, explicit resource
evidence, or shared principal/session references. Shared field names alone do
not connect operations.

Groups are capped at 12 operations and 32 groups. Each operation is capped at
32 observation/context references, 64 field names, and 16 provenance references
per field. Documentation, dependency, correlation, resource-evidence, and
unresolved-observation records also have fixed limits. The input records
truncation counts. Ambiguous correlation statuses and their available temporal
details are retained when their groups fit the limits. Raw HTTP bodies, query
values, cookies, authorization headers, passwords, session tokens, and
correlated values are excluded. The model input contains only selected groups,
not the full operation inventory.

## Proposal and verification semantics

The current schema permits only `workflow_dependency` proposals. Every model
proposal remains classified as `inferred`, including proposals that have
deterministic support. The explanation is model-authored and is not
independently validated as natural-language reasoning.

Each verification records separate dimensions:

| Field | Meaning |
| --- | --- |
| `structural_status` | `structurally_valid` means IDs, operation bindings, origin and policy checks passed. `rejected` means at least one such check failed. |
| `evidence_support_status` | `supported` means an existing deterministic dependency has the same direction and its observations are cited. `not_established` means the cited records do not independently establish a dependency. `conflicting` means a cited deterministic edge conflicts with the proposed direction. |
| `classification` | A structurally valid proposal is `inferred`. A structurally rejected proposal is `rejected`. |

Structural validity does not establish that the model's explanation is
correct. Evidence support covers only the bounded producer-to-consumer
workflow relationship. It does not establish resource identity, ownership,
authorization failure, or security impact. Resource interpretation conflicts
are retained as context and do not by themselves refute a broader workflow
dependency. Principal and session differences are reported explicitly and do
not establish a vulnerability.

## Provider reliability

The component is disabled by default. Set
`AI_SEMANTIC_DISCOVERY_ENABLED=true` to enable it. Select exactly one provider
with `LLM_PROVIDER=gemini` or `LLM_PROVIDER=groq`, then configure that
provider's API key and optional model. The component has no automatic provider
failover. Authentication errors, timeouts, rate limits, server errors, empty
responses, and malformed responses are returned as recorded result statuses.
Provider diagnostics are bounded and passed through secret redaction.

## Use

```python
from ai.reasoning import run_semantic_discovery

passive_result = infer_passive_dependencies_from_har(har_path, target_url)
semantic_result = run_semantic_discovery(passive_result)
```

`SemanticDiscoveryResult.to_dict()` records provider and model, input and
schema versions, prompt version and hashes, proposal records, verification
states, and a bounded error code when reasoning fails. The passive result is
not mutated. A failed or invalid model response leaves deterministic discovery
results unchanged.
