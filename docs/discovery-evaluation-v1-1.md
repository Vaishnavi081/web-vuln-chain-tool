# Discovery Evaluation v1.1

## Purpose

This follow-up keeps discovery profile-free and tests three limits exposed by Controlled Discovery v1. The candidate rules and production evidence model were left unchanged during the experiment.

Run it from the repository root with:

```sh
./.venv/bin/python -m benchmarking.discovery_eval_v1_1
```

The cases and ground truth are stored separately in `data/discovery_evaluation_v1_1/cases.json` and `ground_truth.json`. The report records the ground-truth label-map digest. Active validation runs only against the local positive mass-assignment fixture.

## Results

### Missing operation evidence

The baseline contains registration and protected-route descriptions, with the login operation absent. Discovery produces no candidate and misses the labelled relationship. Adding one passive HAR login observation produces one matching mass-assignment candidate. Discovery remains profile-free and input-order independent. A separate reference-profile validation against the local fixture confirms the hypothesis with four requests and evidence grade E2.

This shows that the present heuristic can recover from a missing operation when a subsequent observation supplies the route and credential fields it expects. It does not show automatic capture or extraction of that observation. The generated proposal remains marked ineligible for automatic validation. The fixture validation is an experimental reference check.

### Shared resource with unrelated fields

Two passively recorded operations use fields named `packet`, `envelope`, and `contents`. An observed same-resource claim links the write and read. The resource relationship model assesses the link as `observed` with one supporting claim. Candidate generation emits no proposal. Its rejection reasons say that object-ID and owner fields are absent.

This directly tests the resource model’s role. It can preserve an observed resource relationship, while the current candidate generator still requires family-specific operation roles or field evidence before making a proposal.

### Unfamiliar recovery flow

Two recorded POST operations form an account-recovery sequence and share an observed resource reference. The relationship model again reports `observed`. Candidate generation emits no proposal. Its available candidate contracts remain mass assignment and multi-session IDOR, so this recovery relationship is outside the current family scope.

This case is a workflow dependency, not a validated vulnerability. It establishes that the present discovery layer does not construct relationships for a new workflow family from the supplied resource evidence.

## Interpretation

The missing-operation result is encouraging. One passive observation changes the outcome from a missed relationship to a matched candidate, followed by a successful local validation.

The two resource-evidence cases expose a separate boundary. The evidence layer can represent and assess same-resource claims. Those claims do not independently drive candidate generation when the current family rules lack their expected signals. The experiment therefore shows that resource relationships enrich candidates after family-specific triggers, while they do not yet serve as a general discovery source.

The same-resource claims in this experiment are manually annotated from controlled HAR-style case data. Automatic extraction of resource references from raw recorded traffic remains untested. No external applications were contacted.

The machine-readable results are in `data/discovery_evaluation_v1_1/report.json`. The corrected v1 combined report is in `data/controlled_discovery_v1/combined_report.json`.
