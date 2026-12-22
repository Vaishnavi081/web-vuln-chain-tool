# Candidate Evaluation v1

The controlled [case dataset](../data/candidate_eval_v1/cases.json) contains
eight labelled offline scenarios. It includes positive relationships for both
enabled families, deliberate field-name coincidences, an incomplete positive
case, a conflicting route-template case, and an unfamiliar route convention.
The labels describe the synthetic scenarios. They are not labels from a live
application assessment.

Run the evaluator from the repository root with
`python -m benchmarking.candidate_eval --output data/candidate_eval_v1/report.json`.
The checked-in [machine-readable report](../data/candidate_eval_v1/report.json)
contains the dataset hash, per-case candidate judgements, missed labels,
diagnostic reason codes, and aggregate metrics. It contains no request bodies
or credentials.

Precision counts proposals matching an explicit family and operation-role
label. Recall counts all labelled relationships, including the incomplete case
whose login operation is absent. A second recall figure counts only labels
whose referenced operations appear in the case. The negative-case false
positive rate is the share of negative cases with at least one proposal.
Traceability checks that every proposal references existing operation and
observation IDs. Profile independence compares proposals with and without
the supplied profile. Determinism compares normal and reversed input order.

On this deliberately small dataset, the generator matches three relationships,
produces two false positives from field-name coincidence, and misses the
incomplete relationship. Precision is 0.60, recall over all labelled
relationships is 0.75, and two of three negative cases produce a proposal.
These figures measure the fixture set only. They do not estimate performance
on unfamiliar deployed applications or establish vulnerability impact.

The v1.1 development and holdout evaluation is documented in [Candidate Generation v1.1](candidate-generation-v1.1.md).
