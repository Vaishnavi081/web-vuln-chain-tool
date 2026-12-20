# Relationship to prior work

This file records the provenance of ideas discussed in the current methodology.
The repository's graph is an **offline candidate generator** over saved scanner
findings; it is not a reproduction of any cited system or benchmark.

| Source | Idea and status in this project | Where the citation belongs |
| --- | --- | --- |
| [Fikes and Nilsson, *STRIPS* (1971)](https://ai.stanford.edu/~nilsson/OnlinePubs-Nils/PublishedPapers/strips.pdf) | Preconditions and effects are established planning vocabulary, used to describe possible dependencies. | [Contribution statement](docs/contribution-statement.md), related work; [taxonomy](docs/week1-taxonomy.md), method. |
| [Ou, Govindavajhala and Appel, *MulVAL* (2005)](https://static.usenix.org/publications/library/proceedings/sec05/tech/full_papers/ou/ou_html/) | Multistage security dependency analysis is prior work. The present graph uses saved web findings and does not implement MulVAL's Datalog rules. | [Contribution statement](docs/contribution-statement.md), related work; [README graph section](README.md#offline-scanner-graph-and-candidate-chains), method. |
| [Wang et al., *ChainAgent* (2026), arXiv:2611.25412](https://arxiv.org/abs/2611.25412) | Capability and precondition representation over security-relevant objects, plus backward search from unmet preconditions and forward search from capabilities, are ChainAgent's formulation. This project uses the vocabulary and the idea of looking for candidate dependencies. Its current [graph](web_chain_cli/chain_graph.py) applies deterministic rules to saved scanner findings and traverses forward from selected finding classes to an objective. It does **not** implement ChainAgent's object taxonomy, source-code discovery or backward search. | [Contribution statement](docs/contribution-statement.md), related work and method; [README graph section](README.md#offline-scanner-graph-and-candidate-chains). |
| [He et al., *TAILOR* (2026), arXiv:2609.37006](https://arxiv.org/abs/2609.37006) | Separating state preparation from trigger execution is TAILOR's contribution. It motivates recording prerequisites, but the offline graph does not prepare state or execute triggers. | [Contribution statement](docs/contribution-statement.md), related work; [README graph section](README.md#offline-scanner-graph-and-candidate-chains). |
| [TarantuBench v1](https://github.com/Trivulzianus/TarantuBench), [PACEbench (2025)](https://arxiv.org/abs/2510.11688), [CTFExplorer (2026)](https://arxiv.org/abs/2602.08023), [CVE-Bench (2025)](https://proceedings.mlr.press/v267/zhu25i.html) | External benchmark context. None of these datasets was run for the saved packet pilot or local graph fixture. Their published scores are not this project's scores. Any future comparison must name the dataset version, this project's run, and the denominator. | [Contribution statement](docs/contribution-statement.md), related work and evaluation limitations. |
| [XBOW](https://xbow.com/platform) | External autonomous security platform cited as industry context in the Stage I report. It is a product, not a dataset used in this evaluation. | [Stage I report](reports/report_contents/PROJECT_REPORT.md), related work. |

## This project's contribution and evidence boundary

The [finding and relationship taxonomy](docs/week1-taxonomy.md) specifies
minimum support and what a finding does not establish. The
[four-variant protocol](docs/week2-extraction-protocol.md), frozen prompt,
exact citation checks, provenance records, memorization diagnostic and human
adjudication measure how well a proposed relationship follows from supplied
evidence. The graph emits `co_occurs` or `hypothesis` edges and `candidate`
chains; structural overlap never becomes `enables` by graph traversal.

The [saved evaluation findings](docs/evaluation-findings-draft.md) are bounded
development observations. The LastPass incomplete-bridge result has a
denominator of one; the four fresh Django r2 attempts failed citation
validation; and no eligible same-pair four-variant group was established in the
acquired material. The Swagger `authz` and ffuf `exposure` inflation fixes are
part of the diagnostic history. The [local fixture audit](reports/chain-demo/local-fixture-audit.json)
adds a later 403-status `authz` inflation finding. The Django candidate has no
completed human adjudication or qualifying score; its review is
[deferred](research/evaluation/acquisition-sources/packet-7e29-r2-deferral.json).
These observations do not measure live chain-discovery performance or establish
model-wide rates.

The engineering correction is itself recorded: the local synthetic fixture
followed `0 → 2 → 0` candidate paths after unsupported labels were introduced
and then corrected. The final zero is a negative control, not a chain discovery
demonstration. The [known-chain demonstration plan](docs/known-chain-demonstration-plan.md)
defines the next comparison against a labelled external fixture.

The duplicate-edge correction is also part of the audit trail: when an exact
capability transfer exists, the generic authn→authz fallback is suppressed so
one relationship is not counted twice. The matcher and the current
class-based-goal limitation are documented in
[capability-vocabulary.md](docs/capability-vocabulary.md).
