# Phase 12 baseline and current gaps

The [Phase 12 plan](phase12-fixture-generalization-plan.md) is now in the repository. Its object-read family ID was aligned with the existing `multi_session_idor_read` allowlist entry. This baseline does **not** mark Phase 12 complete.

## Existing evidence

- [Positive chain fixture tests](../tests/test_positive_chain_fixture.py) and [deterministic contract tests](../tests/test_deterministic_chain_contracts.py) cover successful and denied outcomes on the existing local servers. Those tests supply findings and profiles. They do not establish scanner discovery across independent applications.
- The new [mass-assignment membership fixture](../fixtures/phase12/membership_access_mass_assignment.py) maps a submitted dotted attribute into a nested workspace-membership record. With the shared contract frozen at `e9dccda`, its profile-only live CLI positive run reached E2 and its safe negative control denied the protected read with 403. The [tenant-membership IDOR fixture](../fixtures/phase12/tenant_membership_idor.py) separately exercises active workspace membership without owner-ID authorization and reached E2. Both independent models have live CLI positive and negative evidence; their incomplete and ambiguous cases remain focused contract tests.
- [Scope accounting](../config/scope.py) has a shared request counter, per-component counts, and a hash-chained audit. [Metered proxy tests](../tests/test_metered_proxy.py) cover scanner and Python accounting together. The audit uses opaque path IDs, so existing reports cannot reconstruct declared-versus-observed route coverage from it.
- The follow-up [operational closure](phase12-operational-closure.md) adds per-request lifecycle records to new live reports and records local kill-switch measurements. Earlier fixture reports are historical and do not contain retroactive request events.
- The [full-pipeline capability assessment](full-pipeline-capability-assessment.md) separates scanner observations, operator-supplied profiles, deterministic candidate construction, and validation evidence. It concludes that the live product is a bounded verifier for two contracts; general discovery on unfamiliar applications remains unproven.
- Existing scanner coverage in [main.py](../main.py) records submitted targets and request counts. A submitted target is not proof that the scanner observed a particular operation.

### Independent design axes and live results

| Design | Family | Authentication | Request and route shape | Security model | Phase 12 evidence |
| --- | --- | --- | --- | --- | --- |
| Primary mass-assignment / object-read server | Both | Bearer session | Flat JSON registration, login, and resource routes | Direct role assignment; direct resource-owner identity | Baseline design; prior local tests used supplied findings |
| Alternate privilege server | Mass assignment | Bearer session | Different route and field names | Flat `permission=root` assignment | Not counted as independent; same flat field-assignment mechanism |
| Portable record server | Object read | Bearer session | Alternate routes and nested JSON | Owner reference in nested response | Not counted as independent authorization design |
| Nested-tenant server | Object read | Bearer session | Tenant-prefixed creation and separate read path | Direct owner-ID equality | Earlier diagnostic only; profile and route hints needed |
| Tenant-membership reference | Object read | `Session` token | Form-discoverable routes, workspace create path, separate vault read path | Active workspace membership; vulnerable mode omits resource-workspace comparison | Independent design; live CLI E2 positive and 403 negative control |
| Nested-membership access | Mass assignment | `Session` token | Dotted request attribute mapped into nested membership; separate session and operations routes | Effective access is read from nested workspace membership, not a flat account role | Independent design; live CLI E2 positive and 403 negative control |

The two design clusters per family differ in their security model and request representation, not only in names. Both new fixtures still use explicit profiles and reachable HTML navigation. OpenAPI route artifacts provide structural hints only and are not treated as evidence that a field is security-sensitive.

## Read-only assessment tool

[phase12_operational_coverage.py](../benchmarking/phase12_operational_coverage.py) accepts recorded run summaries. It maps concrete paths to declared route templates with method and segment matching, preserves observed paths, and leaves equally specific matches ambiguous. It requires a run-level target fingerprint for event ledgers and checks request lifecycle IDs, duplicate dispatches, and supplied component totals. It accepts only the two family IDs and stable `ABS_*`/`VAL_*` codes, counts failure stages, and hashes its input. It makes no network requests. Absent declarations, route observations, and event records produce explicit unknown states. A reconciled ledger means the **supplied records are arithmetically consistent**; it cannot prove that every request was captured. The companion [tests](../tests/test_phase12_operational_coverage.py) cover those boundaries.

## F1–F7 status

| Criterion | Current status | Gap |
| --- | --- | --- |
| F1 Independent fixtures | Met for the two documented design clusters per family | Direct-owner versus workspace-membership IDOR and flat-role versus nested-membership mass assignment are materially different models. The larger fixture pack is still pending. |
| F2 Scenario coverage | Partial | Both independent fixtures have full CLI positive and negative runs plus focused incomplete and ambiguous tests. These latter cases are not full CLI evaluations, and the pre-existing fixture set still needs a complete scenario inventory. |
| F3 Route coverage | Partial | Katana observed 4/4 operations on the IDOR membership fixture and 3/3 on the nested-membership mass-assignment fixture without OpenAPI. A route table for every scored and incomplete run is still missing. |
| F4 Unified ledger | Met for new runs | Python and supported scanner traffic share one budget and rate policy. Per-request lifecycle records reconcile through the Phase 12 analyzer; unsupported scanner proxy accounting fails before child dispatch. Historical fixture reports predate the ledger. |
| F5 Kill switch | Met | Local measurement: new Python dispatch blocked within 0.000780–0.002066 s (10 samples); scanner child exit within 0.208759–0.211910 s (5 samples). An in-flight request returned after 0.357587 s and its response was rejected. |
| F6 Outcomes | Partial | The two independent fixtures have E2 positive and denied negative CLI outcomes plus focused abstentions. A complete family-level grade, reason-code, and stage distribution is not assembled. |
| F7 Reproducibility | Partial | Both independent live runs have hashed report packs and replay commands. The fixed multi-run fixture pack and versioned full-family envelope remain outstanding. |

**Exit status: Phase 12 incomplete.** The frozen contracts now have positive E2 results on direct-owner versus membership-scoped IDOR and flat-role versus nested-membership mass-assignment designs. The two new independent fixture evaluations used scanner-discovered routes and explicit profiles; their negative controls reached 403. F4 and F5 now pass for new runs. Full CLI incomplete/ambiguous cases, route coverage tables for every scored run, complete family-level outcomes, and the reproducible multi-run report pack remain open. No broad discovery-rate claim is made, and the unattended allowlist and shared chain logic remain unchanged.

The first live [nested-tenant run](phase12-nested-tenant-first-run.md) found only the root route and produced no hypothesis. Its earliest failure was route discovery; default profile binding was also incomplete. This run preserves the failure before any fixture or profile adjustment.
