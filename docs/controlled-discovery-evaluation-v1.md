# Controlled Discovery Evaluation v1

## Purpose

This experiment measures whether profile-free candidate discovery can recover labelled operation relationships from controlled application descriptions, and whether the existing validator can confirm or reject the resulting hypotheses against local fixture applications.

It separates discovery quality from software regression coverage. It does not estimate performance on deployed applications.

## Protocol

The experiment has a development split and a separate holdout split. Each split has an application-description JSON file and a separate ground-truth JSON file. Ground truth is joined by application ID and role references. The end-to-end report records a SHA-256 digest of the exact label map used for scoring.

Run the offline scoring and local validation from the repository root with:

```sh
./.venv/bin/python -m benchmarking.controlled_discovery_eval development --output data/controlled_discovery_v1/development_report.json
./.venv/bin/python -m benchmarking.controlled_discovery_eval holdout --output data/controlled_discovery_v1/holdout_report.json
./.venv/bin/python -m benchmarking.run_controlled_discovery_v1
```

The candidate generator receives imported endpoint, method, and field descriptions. No application profile is passed to discovery. Input-order independence and evidence traceability are also checked in the offline report.

For end-to-end validation, the runner starts each named fixture on an ephemeral loopback port. Where a candidate has a reference profile, it builds deterministic validation hypotheses and sends requests only to that fixture. These profiles are supplied for the validation experiment, after discovery has run. The validation step does not supply discovery with a profile or generate candidates with an LLM.

## Cases

| Split | Application case | Ground truth and challenge |
| --- | --- | --- |
| Development | `dev_standard_mass_assignment` | Positive register/login/admin relationship using the standard fixture. |
| Development | `dev_standard_multi_session_idor` | Positive create/read relationship with two principals using the standard fixture. |
| Development | `dev_ignored_privilege_field` | Similar registration fields, but the fixture ignores the requested privilege value. |
| Development | `dev_incomplete_registration` | Positive fixture relationship with the login operation omitted from the imported descriptions. |
| Development | `dev_contradictory_operation_metadata` | Positive fixture relationship where two imported descriptions assign conflicting roles to the registration route. |
| Holdout | `holdout_alternate_mass_assignment` | Positive mass-assignment relationship with alternate route names and renamed identity and privilege fields. |
| Holdout | `holdout_portable_idor` | Positive two-principal object relationship with alternate routes and nested response fields, including explicit field semantics. |
| Holdout | `holdout_field_coincidence` | Negative case whose registration-like and preference operations share superficial identity fields. |
| Holdout | `holdout_nested_tenant_documents` | Positive two-principal relationship with a tenant-nested create route, a separate vault read route, and deeply nested response fields. |

The holdout descriptions and labels are separate from the development split. The alternate mass-assignment and portable IDOR shapes do not appear in the development cases. The nested tenant/document application was added solely for this holdout and is absent from the development cases. These are still local synthetic fixtures.

## Scoring

A proposal matches one labelled relationship when its family and operation-role finding references match the label. Each label can match once.

- Precision is correct proposed relationships divided by all proposals.
- Recall is correct proposed relationships divided by all labelled relationships.
- False positives are unmatched proposals.
- Missed relationships are labels without a matching proposal.

Validation outcomes are reported separately. `confirmed` and `failed` reflect actual local validator runs. At the relationship level, a missed label means discovery generated no matching candidate. At the candidate level, `unvalidated_candidate_count` means discovery generated a proposal with no validation run. `validation_attempted_candidate_count` counts proposals with a run, and `validation_status_counts` separates confirmed, failed, and other outcomes. A failed validation does not remove a discovery false positive from the discovery score.

## Results

| Split | Cases | Labels | Proposals | Correct | False positives | Missed | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 5 | 4 | 3 | 2 | 1 | 2 | 0.67 | 0.50 |
| Holdout | 4 | 3 | 4 | 3 | 1 | 0 | 0.75 | 1.00 |
| Combined descriptive counts | 9 | 7 | 7 | 5 | 2 | 2 | 0.71 | 0.71 |

Development validation confirmed the standard mass-assignment and multi-session IDOR candidates. The similar-fields case produced a candidate, then failed its privilege assertion against the fixture. The incomplete and contradictory metadata cases produced no candidate.

Holdout validation confirmed all three positive relationships, including the nested tenant/document structure. The superficial field-coincidence false positive was not validated because that case has no reference profile. Its false-positive status comes from the pre-established ground-truth label.

Both splits were profile-free during discovery, input-order independent, and fully traceable to imported observations. The machine-readable results are in `data/controlled_discovery_v1/development_report.json`, `holdout_report.json`, `development_end_to_end_report.json`, and `holdout_end_to_end_report.json`.

Across the nine cases, two labelled relationships had no matching candidate. Seven candidates were generated, six received validation attempts, and one remained unvalidated. Of the six attempts, five confirmed and one failed. The combined counts are in `data/controlled_discovery_v1/combined_report.json`.

## Limits

This is a small synthetic experiment with nine application cases and seven labelled relationships. The observed precision and recall are descriptive counts for these cases and should not be treated as general performance estimates.

The input consists of already enumerated endpoint descriptions. The experiment does not measure route discovery, crawling, scanner coverage, or extraction quality. The validation profiles provide explicit reference workflows, so validation results do not establish automatic chain construction. All active requests target local fixture servers. No external application is contacted.

The misses on incomplete and contradictory metadata, plus one false positive in each split, show that profile-free discovery currently has useful coverage and clear failure modes while remaining dependent on stronger operation-role and behavioral evidence.
