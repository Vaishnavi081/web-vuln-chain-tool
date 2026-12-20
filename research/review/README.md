# Review architecture and feedback protocol

## What runs today

The assess command records passive browser activity and generates a review case with Groq privacy findings and optional category comparisons. Its citation graph shows where an assertion came from. The local review command now also accepts independent analyst case packets. There is no automatic conversion of a browser observation into a vulnerability. The two input formats share the reviewer controls and private report writer.

    supplied evidence → individual findings → optional analyst hypotheses
                                 ↓                       ↓
                            independent human decisions
                                         ↓
                       original case + review history + summary

Each E record is a short redacted evidence statement. Each F claim has evidence citations and limitations. Each H claim cites evidence and references at least two distinct findings. H records are supplied explicitly for offline cases or proposed by Groq for passive privacy reviews. IDs are local to a case. The validator checks structure and references only. A reviewer must assess meaning. A correction preserves the original text. Each assessment has its own decision, so an accepted finding never approves a relationship. No decision triggers validation.

[Example](example.json) is an analyst interpretation of the [local demo](../../reports/assess/privacy-demo/review.json) and its [sample policy](../../reports/assess/privacy-demo/policy.json). F3 stands alone. Remove hypotheses entirely for an individual-only case. This fixture illustrates privacy review, not a confirmed vulnerability.

## How six sources informed the design

| Source | Design choice or research question |
|---|---|
| [ChainAgent](https://arxiv.org/abs/2611.25412) | Review components and claims about their relationship separately. Browser summaries offer less evidence than its source-code setting. |
| [Wang et al.](https://pubmed.ncbi.nlm.nih.gov/31370171/) | Keep observation, interpretation and verification distinct. Reviewer acceptance never counts as experimental verification. |
| [Wahl et al.](https://www.researchgate.net/publication/400977963_Automated_Exploit_Chain_Modeling_and_Analysis) | Define explicit item types and references. This packet format does not implement formal model checking. |
| [ZeroThreat](https://zerothreat.ai/blog/ai-exploit-chains-discovery-to-exploitation) | Test whether grouping actually helps reviewers while keeping standalone items visible. Treat vendor claims as motivation only. |
| [Anthropic](https://www.anthropic.com/research/discovering-vulnerabilities-with-claude) | Record the evidence limits and distinguish independent verification from model output. |
| [Invicti](https://www.invicti.com/blog/security-labs/exploiting-php2shell-node2shell-rce-with-local-ai-models) | Separate local review from model availability so reviewers can repeat judgments on fixed inputs. |

## Repeat from the repository root

    RUN=$(mktemp -d reports/review-XXXXXX)
    exploit-chain review research/review/example.json --reviewer local -o "$RUN/first.json"
    exploit-chain review "$RUN/first.json" --reviewer local -o "$RUN/second.json"

Use the second command only for deferred or pending items. Use the untouched original in a new run for independent review. Enter defers. Ctrl-D saves completed decisions and returns a nonzero status. A changed case requires fresh decisions. Hash checks detect incidental edits, not malicious rewriting. Keep notes redacted. Share the item ID, expected interpretation, observed interpretation and reason for disagreement.

## Next evaluation

Freeze independent historical cases before scoring. Include unrelated findings, missing evidence and conflicting records. Have two reviewers assess the same original separately. Compare agreement, deferral, correction and unsupported conclusions separately for F and H. Count cases with no relationship and report denominators. Future work includes structured source pointers, review time and adjudication. Do not report reviewer agreement as discovery accuracy.
