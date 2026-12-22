# Resource relationships and restricted lab validation

## Resource and operation relationship model

`evidence.relationships` accepts typed claims that connect two observations from distinct, same-origin operations through opaque resource references. Every claim retains the two observation IDs, both resource references, comparison, and source basis. Supported bases are `observed`, `documented`, and `inferred`; no claim produces `unknown`, and opposing claims produce `conflicting`. Recorded claims require two recorded transactions. Documentation claims require two imported documentation observations.

Resource references are opaque `R-` tokens supplied by the caller. The model does not derive them from field names or raw identifier values. It records principal references separately as same, distinct, conflicting, or unknown context. A shared resource reference does not prove ownership. Distinct principal references do not prove authorization failure.

Every relationship assessment retains the sorted individual claims alongside their evidence IDs. Conflicting assessments therefore preserve both supporting and contradicting claims. A same principal reference means only that observations carry the same caller-provided opaque reference; it does not prove the same authenticated person.

Candidate proposals now include the relationship assessment. Explicit observed or documented links can suggest semantic support. Inferred links remain labelled as inferred in the relationship record. A conflict marks semantic assessment as conflicting. Every candidate remains evidence-incomplete and validation-ineligible until the required account, principal, owner, and final-effect evidence is actually established.

## Restricted manual lab bridge

`evidence.integration.run_reviewed_lab_candidate` connects an existing passive proposal to `validation.validator.validate_hypothesis` through a manually reviewed `Hypothesis`. Its preflight requires:

- An HTTP loopback target, a one-origin `ScopeContract`, a kill switch, a request cap no greater than 20, and a rate cap no greater than five requests per second.
- Manual review marked approved or approved-edited, with explicit authorized and non-destructive lab controls.
- Matching candidate ID, family, and original observation lineage.
- One to eight GET, HEAD, or POST steps, each bound to exactly one inventoried same-origin operation. Candidate operations must all appear in the reviewed recipe.
- Per-step approval passed to the existing validator.

The adapter executes a copy of the reviewed hypothesis so the input hypothesis and passive proposal remain unchanged. It records the validator result separately through the existing sanitized run-record format. `ValidationFeedback` references the original candidate observations and records which listed prerequisites the run checked. It does not rewrite the original candidate lifecycle. A separate post-run lifecycle reports the validator outcome while preserving the pre-run eligibility decision. Feedback is not automatically inserted into the inventory, and the adapter does not invent new resource relationships from response field names.

Prerequisite checks carry `supported`, `contradicted`, `inconclusive`, or `not_checked`, with validator observation IDs and a run ID. A failed or partial run is not proof of application-wide absence. A confirmed outcome requires completed requests, projected linked evidence, and verified E2 evidence.

`evidence.feedback.ingest_validation_feedback` converts run records into separately identified `ValidatorObservation` entries in an append-only `FeedbackLedger`. It uses stable validator step IDs and rejects prerequisite references that cannot be tied to a recorded confirmation step. It deduplicates identical observations by stable content ID and distinguishes same-run conflicts from contradictory outcomes across runs in the same validation context. Outcomes in different declared contexts remain separate. `reconsider_candidate` returns a deterministic lifecycle event with prior and new states, feedback IDs, and policy ID. `append_lifecycle_events` is the persistence boundary. Callers store the returned append-only `LifecycleLedger` and retain ordering across runs. Repeated event insertion is idempotent.

Evidence completeness becomes sufficient only when every prerequisite listed by the candidate has supporting feedback in one validation context and none is contradicted in that context. Partial support and support split across contexts leave completeness incomplete. Outcomes from separate contexts are not combined unless a future explicit context-equivalence mechanism supports that decision. Inconclusive evidence can omit an observation reference because the check may not have produced an observation. Supported and contradicted outcomes require at least one validator observation reference that is present in the run record. Policy-blocked evidence cannot authorize another run. Reconsideration currently updates lifecycle assessment fields. It does not rerun the relationship generator or add validator routes to the passive inventory.

The bridge is a restricted integration prototype for explicitly reviewed loopback lab recipes. It is not a route from generated proposals to automatic requests. A human still has to construct or edit the executable recipe and approve each request.

## Evaluation counts

The machine-readable reports include application case count, labelled relationship count, proposal count, and matched relationship count separately. The six-case development and holdout datasets each contain three labelled relationships. Each currently has two matches, two false-positive proposals, and one missed relationship: two proposals are correctly matched and two cases are negative with false proposals. Precision is 2/4 = 0.50 and recall is 2/3 = 0.67. Matching development and holdout results show consistency on these fixtures, not generalization.
