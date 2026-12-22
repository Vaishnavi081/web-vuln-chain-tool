# System description

The tool has three connected stages. Evidence normalization converts Nuclei,
ffuf, Katana, Arjun, browser traces, and supplied packet excerpts into bounded,
stable records. Relationship assessment sends only the selected packet fields
to the configured model and validates any returned citations locally. Candidate
chain analysis builds an offline graph from saved findings and enumerates paths
without probing a target or asking a model to traverse the graph.

The evidence contract is explicit. A finding keeps its class, source tool,
rule, asset, severity, bounded response context, and provenance index. A packet
keeps `F1`, `F2`, and `E1`, along with source and prompt hashes. Exact citation
validation checks that a proposed quote is present in the required record and
that all required records are cited. Human review appends decisions while
preserving the original response.

The graph contains finding nodes and typed edges. Shared URLs and parameters
produce `co_occurs` edges. Class rules can propose hypotheses such as
authentication to authorization or injection to an authentication or
authorization finding. Reviewed annotations can produce a more selective
`capability_transfer` edge when a producer's exact capability tuple matches a
consumer's precondition. When that specific edge exists, the generic
authentication-to-authorization fallback is suppressed so one relationship is
not counted twice.

The graph also preserves `candidate_credential_handoff` and
`candidate_precondition` edge types for reviewed browser and capability
evidence. These are candidate edges, not verified exploit relationships, and
remain gated by the same human-review requirement.

Every candidate path is labelled `candidate`. Every hypothesis edge carries
`verification_required`; a path is not a verified exploit chain. Traversal is
deterministic, uses no LLM, and never upgrades a structural edge to `enables`.
The capability vocabulary and its limitations are maintained in
`docs/capability-vocabulary.md`.

The current saved real scan is a negative control: after correcting URL and
403-status classification, it contains 120 configuration observations, three
shared-asset edges, zero capability-transfer edges, and zero candidate paths.
The local synthetic fixture's earlier two paths were audited as unsupported
labels and corrected to zero paths. These results demonstrate the audit
boundary and graph behavior; they are not chain-discovery success rates.

Terminal goals default to finding-class filtering. The offline proposer also
accepts an explicit capability goal through its Python API and CLI. A saved
Basket IDOR E1 run now supplies one positive-control replay through reviewed
capability annotations. Those case-specific annotations were authored after
the result was known, so independent chain-recovery accuracy remains unmeasured.
