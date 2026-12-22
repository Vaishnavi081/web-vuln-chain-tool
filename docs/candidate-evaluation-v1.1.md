# Candidate Evaluation v1.1: error analysis and handoff boundary

This milestone keeps the v1.1 generation rules fixed. It evaluates why plausible candidates are wrong or missed, separates candidate existence from validation eligibility, and defines an offline interface to the existing controlled validator. No passive proposal is executed.

## Lifecycle dimensions

`CandidateProposal.lifecycle` records five independent dimensions. A proposed relationship has `structural_assessment=matched`; a rejected pairing is `partial` or `unsupported`. Compatible declared operation roles suggest a semantic relationship; field names alone leave it `unknown`, and contradictory declarations make it `conflicting`. Evidence completeness is `incomplete` for every current proposal. Validation eligibility is `ineligible`; validation outcome is `not_attempted`. The legacy `status`, `uncertainty`, and `validation_eligible` fields remain for existing callers, but the lifecycle keeps their meanings separate. A semantic suggestion is still documented or reported metadata, not observed security behavior.

## Error analysis

The [development cases](../data/candidate_eval_v12/development.json) and separate [holdout cases](../data/candidate_eval_v12/holdout.json) each contain six labelled synthetic scenarios: three negatives and three positives. Each case records the assumption it challenges, the evidence that distinguishes its label, and what additional evidence validation would need. The [development report](../data/candidate_eval_v12/development_report.json) and [holdout report](../data/candidate_eval_v12/holdout_report.json) retain proposal signals and observations, rejected pairings, missed labels, and lifecycle states.

| Set | Cases | Labelled relationships | Matched | False positives | Missed | Precision | Recall | Negative cases with proposals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 6 | 3 | 2 | 2 | 1 | 0.50 | 0.67 | 2/3 |
| Holdout | 6 | 3 | 2 | 2 | 1 | 0.50 | 0.67 | 2/3 |

The two false positives in each set arise from the same assumptions: account-shaped fields are treated as a registration and authentication workflow, or an ID and owner field are treated as one resource. A recorded HTTP shape still does not prove the two operations share a resource or principal. The matched relationships have compatible declared operation roles and field meanings, which distinguish them at the metadata level. Those declarations do not prove a security effect. The missed positive in each set has compatible operation roles but unfamiliar field names with no field-meaning metadata. The generator correctly cannot identify the required privilege or credential fields from roles alone.

The evaluator checks reversed and rotated observation order. It also repeats one finding with a different source and checks that candidate IDs, uncertainty, lifecycle, and eligibility do not become stronger. Every case passes those invariants. Supporting observation references can grow, but repetition is not a confidence score. These controlled labels express fixture intent and do not measure deployed application performance. The original eight-case benchmark and v1.1 reports remain available; their precision figures should not be compared as if the sets were statistically equivalent.

## Controlled validation boundary

`evidence.handoff.build_handoff_manifest` validates operation and observation lineage and emits the candidate ID, contract ID, role bindings, lifecycle, missing artifacts, and blockers. For every current proposal, `ready_for_handoff` is false. A future adapter must establish the missing semantic relationship, bind a complete recipe to the cited operations, apply the existing scope contract and intent review, and retain per-step approval. It must then hand the reviewed recipe to `web_chain_cli.candidate_execution.execute_reviewed_candidate`, which invokes `validation.validator.validate_hypothesis`. A manifest is an audit record, not an execution token. No rule in this milestone can turn it into a live request.

The existing candidate runner produces sanitized run records with candidate ID, request occurrence, validator outcome, evidence grade, step observations, and linked evidence when confirmation can be projected. `evidence.handoff.feedback_from_run_record` projects such a record into `ValidationFeedback` linked to the original passive observation IDs. A run with no request becomes `not_attempted`. A failed or partial run remains `inconclusive` at the relationship level; it is not proof of application-wide absence. A `confirmed` outcome requires completed requests, projected linked evidence, and verified E2 evidence. This feedback record is new candidate-linked evidence, but it is not automatically reinserted into the operation inventory or used to reconsider candidates. That feedback loop requires a separate provenance and deduplication design.

The current handoff boundary therefore exposes the exact work remaining for an end-to-end engine: verified operation-to-operation semantics, recipe construction from cited operations, reviewed execution, and feedback ingestion. It does not grant eligibility from matching fields or a synthetic benchmark label.

The resource model and loopback validation prototype are documented in [Resource relationships and lab validation](resource-relationships-and-lab-integration.md). Machine-readable reports include separate application-case, labelled-relationship, proposal, and match counts.
