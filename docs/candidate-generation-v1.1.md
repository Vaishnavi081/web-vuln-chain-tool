# Candidate Generation v1.1: evidence discrimination

`evidence.candidates.analyze_offline_candidates` takes a passive operation inventory and its readiness assessment. It returns `CandidateAnalysis` with proposals, rejected relationships, and a count of omitted rejections. `generate_offline_candidates` remains the proposal-only API. The analysis issues no requests, creates no executable steps, and does not feed validation.

Each proposal records the exact field-name or declared-semantic signals that triggered it and their observation IDs. It also lists assumptions and missing semantic evidence. `structural_only` means the relationship rests on field names. `semantic_suggested` means both operations have compatible declared roles, such as registration and authentication, plus fields with supported declared meanings. A declaration is documentation, not verified behavior. Both levels have `validation_eligible = false`. Neither establishes a security relationship or vulnerability.

Explicit roles that contradict a proposed operation role reject the pairing with `CONFLICTING_OPERATION_ROLE`. Rejections also distinguish missing evidence, different origins, conflicting route metadata, and methods outside the supported rules. Missing metadata means the inventory lacks the evidence; it does not mean the application lacks the behavior. Pairwise rejections are capped at 64 per family, with `omitted_rejections` preserving the number left out.

The v1 eight-case dataset and report remain a regression baseline. The [development dataset](../data/candidate_eval_v1/development_v11.json) covers contradictory roles, partial metadata, and renamed fields with declared meanings. The separate [holdout dataset](../data/candidate_eval_v1/holdout_v11.json) repeats those patterns with different names and routes. Reports are in the same directory. Run `python -m benchmarking.candidate_eval <dataset> --output <report>` from the repository root.

| Dataset | Matched | False positives | Missed | Precision | Recall | Negative cases with proposals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Original eight cases | 3 | 2 | 1 | 0.60 | 0.75 | 2/3 |
| v1.1 development | 2 | 0 | 0 | 1.00 | 1.00 | 0/3 |
| v1.1 holdout | 2 | 2 | 0 | 0.50 | 1.00 | 2/3 |

The holdout false positives remain field-name-only coincidences. Role declarations reject a contradictory pairing, but absence of a declaration cannot distinguish an unrelated workflow. The original missed label still has no observed login operation. These synthetic results do not estimate performance on deployed applications. The validation gate remains closed for every candidate.

The subsequent lifecycle and error-analysis milestone is documented in [Candidate Evaluation v1.1](candidate-evaluation-v1.1.md).
