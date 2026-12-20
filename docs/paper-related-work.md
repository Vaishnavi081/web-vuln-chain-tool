# Related work

Preconditions and effects are established planning vocabulary from Fikes and
Nilsson's STRIPS. MulVAL applies formal dependency reasoning to multistage
security analysis. Recent systems move this vocabulary into web exploitation:
ChainAgent represents vulnerabilities and functional gadgets using capabilities
and preconditions over security-relevant objects, while TAILOR separates attack
state preparation from trigger execution. This project adopts those concepts
as prior work and does not claim to invent them or implement those systems'
source-code discovery and execution pipelines.

TarantuBench, PACEbench, CTFExplorer, and CVE-Bench provide external context
for evaluating cyber-capable agents. Their datasets and published results are
not results of this repository. The current packet pilot and scanner fixtures
are separate material with their own denominators and limitations. XBOW is
included only as industry context in the Stage I report, not as an evaluation
dataset.

The distinction is methodological. Existing chain-discovery work asks whether
an agent can find or execute a chain. This project asks whether a proposed
relationship between two supplied findings is grounded in a cited evidence
span, whether the model over-claims when a transfer point is missing, and
whether a reviewer can audit the decision. Its additions are the typed
relationship taxonomy, four-variant protocol, frozen prompt, citation
validator, provenance records, memorization diagnostic, human adjudication,
and explicit separation of structural hypotheses from supported relationships.

**ChainAgent and TAILOR search for chains; this project measures whether
LLM-discovered relationships are grounded in evidence.**
