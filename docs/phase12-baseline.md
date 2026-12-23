# Phase 12 baseline and current gaps

The [Phase 12 plan](phase12-fixture-generalization-plan.md) is now in the repository. Its object-read family ID was aligned with the existing `multi_session_idor_read` allowlist entry. This baseline does **not** mark Phase 12 complete.

## Existing evidence

- [Positive chain fixture tests](../tests/test_positive_chain_fixture.py) and [deterministic contract tests](../tests/test_deterministic_chain_contracts.py) cover successful and denied outcomes on the existing local servers. Those tests supply findings and profiles. They do not establish scanner discovery across independent applications.
- The primary mass-assignment fixture and [alternate fixture](../fixtures/positive_chain/alternate_mass_assignment.py) differ in route names and privilege representation. The primary object-read fixture and [portable fixture](../fixtures/positive_chain/portable_idor.py) differ in routes and response nesting. The nested-tenant server uses direct owner-ID equality. A separate [tenant-membership fixture](../fixtures/phase12/tenant_membership_idor.py) now exercises active workspace membership without owner-ID authorization; it reaches E2 under its independent profile and has a 403 negative control. The complete family scenario matrix is still pending.
- [Scope accounting](../config/scope.py) has a shared request counter, per-component counts, and a hash-chained audit. [Metered proxy tests](../tests/test_metered_proxy.py) cover scanner and Python accounting together. The audit uses opaque path IDs, so existing reports cannot reconstruct declared-versus-observed route coverage from it.
- Existing scanner coverage in [main.py](../main.py) records submitted targets and request counts. A submitted target is not proof that the scanner observed a particular operation.

### Existing design axes, pending independent scoring

| Existing design | Family | Authentication | Request and route shape | Security model | Scored as independent? |
| --- | --- | --- | --- | --- | --- |
| Primary local server | Both | Bearer session | Flat JSON routes | Role string; direct owner field | No; shared server and supplied findings |
| Alternate privilege server | Mass assignment | Bearer session | Different JSON routes and property names | Distinct privilege string | No; missing complete scenario matrix |
| Portable record server | Object read | Bearer session | Alternate routes and nested JSON | Nested owner reference | No; missing complete scenario matrix |
| Nested tenant server | Object read | Bearer session | Tenant-prefixed creation and separate read path | Direct owner-ID equality | One route/profile-assisted E2 run; not an independent authorization design |
| Tenant-membership reference | Object read | `Session` token | Form-discoverable routes, workspace create path, separate vault read path | Active workspace membership; resource-workspace comparison omitted in vulnerable mode | Yes; separate authorization model with a matching negative control |

This matrix records differences without equating changed names with independent application semantics.

## Read-only assessment tool

[phase12_operational_coverage.py](../benchmarking/phase12_operational_coverage.py) accepts recorded run summaries. It maps concrete paths to declared route templates with method and segment matching, preserves observed paths, and leaves equally specific matches ambiguous. It requires a run-level target fingerprint for event ledgers and checks request lifecycle IDs, duplicate dispatches, and supplied component totals. It accepts only the two family IDs and stable `ABS_*`/`VAL_*` codes, counts failure stages, and hashes its input. It makes no network requests. Absent declarations, route observations, and event records produce explicit unknown states. A reconciled ledger means the **supplied records are arithmetically consistent**; it cannot prove that every request was captured. The companion [tests](../tests/test_phase12_operational_coverage.py) cover those boundaries.

## F1–F7 status

| Criterion | Current status | Gap |
| --- | --- | --- |
| F1 Independent fixtures | Partial | The IDOR evaluation now includes direct-owner and membership-scoped authorization models. Mass-assignment design-axis independence and the family-wide axis matrix remain incomplete. |
| F2 Scenario coverage | Partial | The membership-scoped IDOR fixture now has positive, negative, incomplete, and ambiguous cases in focused tests. Only positive and negative are full CLI runs; family-wide coverage across both supported families remains incomplete. |
| F3 Route coverage | Partial | Katana observed all four declared operations on the membership fixture without OpenAPI. The earlier nested-tenant route failure remains, and route tables are not yet present for the full family matrix. |
| F4 Unified ledger | Partial | Shared counters are tested; the requested per-event run ledger and stop-before-dispatch evidence are not yet in a Phase 12 report pack. |
| F5 Kill switch | Incomplete | No measured stop-latency distribution or in-flight note. |
| F6 Outcomes | Partial | The membership fixture has separate profile-binding, E2 success, and 403 negative-control outcomes; the full two-family outcome distribution is missing. |
| F7 Reproducibility | Partial | The offline analyzer hashes its input; a fixed multi-run fixture pack and versioned end-to-end results do not yet exist. |

**Exit status: Phase 12 incomplete.** The frozen IDOR contract reached E2 on both the existing direct-owner fixture with supplied route hints and the separate membership-scoped fixture with scanner-discovered routes and an explicit profile. The [membership evaluation](phase12-tenant-membership-evaluation.md) now documents all four scenario classes for that fixture, with incomplete and ambiguous behavior verified through focused tests rather than full CLI runs. This is a positive generalization result, not a full Phase 12 pass. The remaining F1–F7 gaps should be resolved before a broad generalization or discovery-rate claim. The unattended allowlist and shared IDOR implementation remain unchanged.

The first live [nested-tenant run](phase12-nested-tenant-first-run.md) found only the root route and produced no hypothesis. Its earliest failure was route discovery; default profile binding was also incomplete. This run preserves the failure before any fixture or profile adjustment.
