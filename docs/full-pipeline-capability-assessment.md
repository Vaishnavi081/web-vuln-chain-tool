# Full-pipeline capability assessment

## Conclusion

The live CLI can execute and validate two known security-chain contracts end to end when their required application contract is available. It has not yet demonstrated general exploit-chain discovery from unfamiliar application observations. The current product is best described as a bounded, profile-driven verifier for two supported families, with scanner-assisted route acquisition and separate exploratory relationship research.

This conclusion separates what the scanner observed, what the operator supplied, what the deterministic contracts proposed, and what validation proved. An E2 result means the chain evidence met its verification rule; it does not score discovery completeness or product-wide confidence.

## What the live pipeline does

| Stage | Current capability | Evidence and boundary |
| --- | --- | --- |
| Route acquisition | Runs configured scanners through the scoped pipeline; can also import same-origin HAR/OpenAPI route hints. Katana found 3/3 declared operations on the nested-membership mass-assignment fixture and 4/4 on the workspace-membership IDOR fixture. | Coverage depends on reachable links/forms or operator-supplied route artifacts. The unchanged nested-tenant first run found only `GET /`; imported route hints did not make a missing application profile ready. OpenAPI supplies operation structure, not established security semantics. |
| Normalization | Converts scanner and imported observations into normalized findings used by the live path. | A normalized route or field is an observation, not proof that two operations share a resource, identity, privilege effect, or authorization relationship. |
| Relationship and candidate construction | `evaluate_deterministic_contracts` tries the two fixed unattended families: mass assignment to privileged access and cross-account object reads. When routes and profile bindings satisfy a contract, it builds a deterministic hypothesis. | This is useful automatic candidate construction inside those two contracts. It is not a general operation-relationship engine. The live path does not call the passive `evidence.candidates` generator. |
| Application contract readiness | `--profile auto` selects a built-in profile only when its complete configured route signature is observed; otherwise it selects generic conventions. Custom application profiles can be supplied explicitly. | The two independent Phase 12 designs used explicit profiles. Those profiles supplied identity, token, privilege or ownership semantics, and expected effects. Automatic inference of unfamiliar security semantics is unproven. |
| Validation | Uses bounded deterministic workflows and checks actual effects. Positive runs on the flat-role and nested-membership mass-assignment designs and on the direct-owner and workspace-membership IDOR designs reached E2. Negative controls denied the protected effect and were not confirmed. | This is the strongest demonstrated live capability: the contracts can validate two different representations per family when bound to an explicit profile. Incomplete and ambiguous behavior has focused-test evidence, not full CLI coverage for every scenario. |
| AI and planner output | Live LLM finding relationships are advisory; the model cannot create executable chain plans. The live planner is a comparison report and does not feed validator actions. | Phase 11 provider and abstention results were unreliable. They do not establish that AI improves live discovery. |

## Research capability is separate

The offline candidate and resource-relationship work accepts already enumerated observations. Its proposals remain incomplete and validation-ineligible until evidence is supplied. The reviewed loopback lab bridge requires a human-authored recipe and approval; it is not automatic execution from a generated candidate.

Controlled Discovery v1 evaluated nine synthetic descriptions with seven labelled relationships and reported 0.71 precision and 0.71 recall. It tested candidate selection after endpoint, method, and field descriptions had already been enumerated. It did not evaluate scanner route acquisition or the full live pipeline. The passive v2.2 suite uses synthetic HAR traces and reports a separate extraction gap for query, form, XML, and plain-text values. These are useful research results, not live application generalization rates.

## What the operator currently provides

For the demonstrated independent Phase 12 runs, the operator had to provide:

- Authorization and a reachable target.
- An explicit application profile describing the workflow-specific identity, token, role or ownership fields, and expected effect.
- Route hints only when scanners could not reach the required operations; the two new membership fixtures did not need imported OpenAPI hints because they exposed navigable forms and links.
- Any credentials or session context required by the target workflow.

The operator did not need to provide a candidate chain recipe for the two positive Phase 12 runs. The deterministic contract constructed one after the explicit profile made the application workflow ready. This is meaningful automation, but the profile still gives the tool much of the application-specific semantic mapping.

## Product-level judgment

The results establish that the existing validators generalize across four documented design clusters, and that scanner observations can supply routes on navigable fixtures. They do not establish that the tool can take an unfamiliar application, infer its relevant relationships and security semantics, and discover a meaningful multi-step weakness without an application-specific contract.

The largest product gap is the boundary from normalized observations to semantic contract readiness and candidate construction. More validators, another fixture variation, RAG, or a larger proposal count would not close that gap by itself. The next evaluation should keep the current two-family boundary and record the exact operator inputs beside scanner observations, generated hypotheses, validation requests, and demonstrated effects. It should score the earliest failure stage without tuning against that evaluation.

This assessment does not claim broad discovery precision or recall. Phase 12 remains incomplete because F2/F3/F6/F7 still lack complete full-CLI scenario and reproducible multi-run coverage, even though F4 and F5 now have operational instrumentation and measurements in the [Phase 12 operational closure](phase12-operational-closure.md).
