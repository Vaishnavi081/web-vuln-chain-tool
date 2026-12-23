# Full-pipeline capability assessment

## Conclusion

The live CLI can execute and validate two known security-chain contracts end to end when their required application contract is available. It has not yet demonstrated general exploit-chain discovery from unfamiliar application observations. The current product is best described as a bounded, profile-driven verifier for two supported families, with scanner-assisted route acquisition and separate exploratory relationship research.

This conclusion separates what the scanner observed, what the operator supplied, what the deterministic contracts proposed, and what validation proved. An E2 result means the chain evidence met its verification rule; it does not score discovery completeness or product-wide confidence.

## What the live pipeline does

| Stage | Current capability | Evidence and boundary |
| --- | --- | --- |
| Route acquisition | Runs configured scanners through the scoped pipeline; can also import same-origin HAR/OpenAPI route hints. Katana found 3/3 declared operations on the nested-membership mass-assignment fixture and 4/4 on the workspace-membership IDOR fixture. | Coverage depends on reachable links/forms or operator-supplied route artifacts. The unchanged nested-tenant first run found only `GET /`; imported route hints did not make a missing application profile ready. OpenAPI supplies operation structure, not established security semantics. |
| Normalization | Converts scanner and imported observations into normalized findings used by the live path. | A normalized route or field is an observation, not proof that two operations share a resource, identity, privilege effect, or authorization relationship. |
| Relationship and candidate construction | [`evaluate_deterministic_contracts`](../reasoning/chain_contracts.py) iterates over the two configured unattended families from [`config/settings.py`](../config/settings.py). It loads the selected profile, takes the profile's expected routes and methods, binds those to normalized operation findings, checks field and role evidence, and constructs the family-specific validation hypothesis when the contract is complete. | This is contract instantiation and evidence binding. The selected family and expected workflow come from the configured contract and profile. The live path does not search arbitrary operation pairs, infer an unknown workflow family, or call the passive [`evidence.candidates`](../evidence/candidates.py) generator. |
| Application contract readiness | [`detect_profile`](../config/profiles.py) selects a built-in profile only when its complete configured route signature is observed; otherwise `--profile auto` selects generic conventions. Custom application profiles can be supplied explicitly. | The two independent Phase 12 designs used explicit profiles. Those profiles supplied identity, token, privilege or ownership semantics, and expected effects. Automatic inference of unfamiliar security semantics is unproven. |
| Validation | Uses bounded deterministic workflows and checks actual effects. Positive runs on the flat-role and nested-membership mass-assignment designs and on the direct-owner and workspace-membership IDOR designs reached E2. Negative controls denied the protected effect and were not confirmed. | This is the strongest demonstrated live capability: the contracts can validate two different representations per family when bound to an explicit profile. Incomplete and ambiguous behavior has focused-test evidence, not full CLI coverage for every scenario. |
| AI and planner output | Live LLM finding relationships are advisory; the model cannot create executable chain plans. The live planner is a comparison report and does not feed validator actions. | Phase 11 provider and abstention results were unreliable. They do not establish that AI improves live discovery. |

## Research capability is separate

The offline candidate and resource-relationship work accepts already enumerated observations. Its proposals remain incomplete and validation-ineligible until evidence is supplied. The reviewed loopback lab bridge requires a human-authored recipe and approval; it is not automatic execution from a generated candidate.

The separate evaluation results locate the gap more precisely.

| Evidence | Result | What was supplied before discovery | What the result establishes |
| --- | --- | --- | --- |
| [Controlled Discovery v1](controlled-discovery-evaluation-v1.md) | Nine synthetic descriptions, seven labelled relationships, five matched proposals, two false positives, and two misses. Combined precision and recall were both 0.71. | Endpoint, method, and field descriptions were already enumerated. Reference profiles were used only after discovery for local validation. | A small profile-free candidate heuristic can select some labelled pairs from curated operation descriptions. The experiment did not include scanner acquisition or raw application-to-operation extraction. |
| [Candidate Evaluation v1.1](candidate-evaluation-v1.1.md) | Development and holdout each had precision 0.50 and recall 0.67, with two false positives and one miss. | Synthetic operation inventory with field names and optional declared roles or field meanings. | Field-name coincidences still create false positives. Unfamiliar field names without semantics cause misses. Candidates remain validation-ineligible. |
| [Discovery Evaluation v1.1](discovery-evaluation-v1-1.md) | A supplied login observation changed a missed candidate into a matched candidate. Two observed same-resource relationships did not produce candidates because family-specific signals were absent. | Manually prepared HAR-style observations and manually annotated resource claims. | Resource evidence can be represented and retained, but it does not currently drive general candidate construction. Raw capture extraction and candidate feedback integration were not evaluated. |
| Phase 11 AI experiments | Provider output validity and abstention were unreliable on the synthetic holdouts. | Sanitized, preselected operation metadata and bounded evidence references. | The advisory model path has not established dependable relationship discovery and does not create live executable hypotheses. |

The passive v2.2 suite uses synthetic HAR traces and reports a separate extraction gap for query, form, XML, and plain-text values. These research results inform design and failure analysis. They do not measure the full live pipeline on an unfamiliar application.

The repository now includes a profile-free live evaluation runner. A scoped run against the nested-membership fixture normalized the form fields and routes, then explicitly abstained on the labelled pair during candidate discovery. The nested privilege field `membership.access` is preserved but is not recognized by the current field-name heuristic. See the [live candidate discovery evaluation](live-candidate-discovery-evaluation-v1.md) for the raw scanner artifacts, frozen discovery result, request ledger, and limits of this finding.

## What the operator currently provides

For the demonstrated independent Phase 12 runs, the operator had to provide:

- Authorization and a reachable target.
- An explicit application profile describing the workflow-specific identity, token, role or ownership fields, and expected effect.
- Route hints only when scanners could not reach the required operations; the two new membership fixtures did not need imported OpenAPI hints because they exposed navigable forms and links.
- Any credentials or session context required by the target workflow.

The operator did not need to provide a candidate chain recipe for the two positive Phase 12 runs. The deterministic contract constructed one after the explicit profile made the application workflow ready. This is meaningful automation, but the profile still gives the tool much of the application-specific semantic mapping.

## Product-level judgment

The results establish that the existing validators generalize across four documented design clusters, and that scanner observations can supply routes on navigable fixtures. The live positive runs began with an explicit profile that named the application routes, fields, identity and token conventions, privilege or owner semantics, and final effect. The deterministic contract then built a validation hypothesis from that contract and bound it to observed operations. This demonstrates automatic hypothesis construction within a supplied family contract. It does not demonstrate profile-free discovery of an unfamiliar chain.

The largest demonstrated product gap is the boundary from normalized observations to useful candidate relationships and contract readiness. The live runner now connects [`observation_from_finding`](../evidence/records.py), [`build_operation_inventory`](../evidence/records.py), and the profile-free [`analyze_offline_candidates`](../evidence/candidates.py) path. It freezes candidate output before profile loading and compares that output with pre-existing ground truth. The first corrected run showed complete route and field normalization for the labelled relationship, followed by a discovery abstention on the nested privilege field. Scanner route evidence, method-specific dispatch, candidate discovery, profile binding, and validation remain separate results.

The live evaluation establishes which layer first limited this known-fixture run. Acquisition and normalization retained the labelled routes and fields. Candidate discovery abstained on the nested privilege field. Profile binding and validation did not receive a candidate. An unfamiliar-application run has not been evaluated.

This assessment does not claim broad discovery precision or recall. The live candidate evaluation contains one labelled relationship and cannot support a broad performance estimate. Phase 12 remains incomplete because F2/F3/F6/F7 still lack complete full-CLI scenario and reproducible multi-run coverage, even though F4 and F5 now have operational instrumentation and measurements in the [Phase 12 operational closure](phase12-operational-closure.md).
