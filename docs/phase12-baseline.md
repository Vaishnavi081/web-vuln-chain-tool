# Phase 12 baseline and current gaps

The [Phase 12 plan](phase12-fixture-generalization-plan.md) is now in the repository. Its object-read family ID was aligned with the existing `multi_session_idor_read` allowlist entry. This baseline does **not** mark Phase 12 complete.

## Existing evidence

- [Positive chain fixture tests](../tests/test_positive_chain_fixture.py) and [deterministic contract tests](../tests/test_deterministic_chain_contracts.py) cover successful and denied outcomes on the existing local servers. Those tests supply findings and profiles. They do not establish scanner discovery across independent applications.
- The primary mass-assignment fixture and [alternate fixture](../fixtures/positive_chain/alternate_mass_assignment.py) differ in route names and privilege representation. The primary object-read fixture and [portable fixture](../fixtures/positive_chain/portable_idor.py) differ in routes and response nesting. The [nested-tenant server](../fixtures/positive_chain/nested_tenant_idor.py) now has a recorded end-to-end run, but it is not an independent authorization design and is not yet covered by the complete scenario matrix.
- [Scope accounting](../config/scope.py) has a shared request counter, per-component counts, and a hash-chained audit. [Metered proxy tests](../tests/test_metered_proxy.py) cover scanner and Python accounting together. The audit uses opaque path IDs, so existing reports cannot reconstruct declared-versus-observed route coverage from it.
- Existing scanner coverage in [main.py](../main.py) records submitted targets and request counts. A submitted target is not proof that the scanner observed a particular operation.

### Existing design axes, pending independent scoring

| Existing design | Family | Authentication | Request and route shape | Security model | Scored as independent? |
| --- | --- | --- | --- | --- | --- |
| Primary local server | Both | Bearer session | Flat JSON routes | Role string; direct owner field | No; shared server and supplied findings |
| Alternate privilege server | Mass assignment | Bearer session | Different JSON routes and property names | Distinct privilege string | No; missing complete scenario matrix |
| Portable record server | Object read | Bearer session | Alternate routes and nested JSON | Nested owner reference | No; missing complete scenario matrix |
| Nested tenant server | Object read | Bearer session | Tenant-prefixed creation and separate read path | Nested tenant document ownership | No; not exercised by current tests |

This matrix records differences without equating changed names with independent application semantics.

## Read-only assessment tool

[phase12_operational_coverage.py](../benchmarking/phase12_operational_coverage.py) accepts recorded run summaries. It maps concrete paths to declared route templates with method and segment matching, preserves observed paths, and leaves equally specific matches ambiguous. It requires a run-level target fingerprint for event ledgers and checks request lifecycle IDs, duplicate dispatches, and supplied component totals. It accepts only the two family IDs and stable `ABS_*`/`VAL_*` codes, counts failure stages, and hashes its input. It makes no network requests. Absent declarations, route observations, and event records produce explicit unknown states. A reconciled ledger means the **supplied records are arithmetically consistent**; it cannot prove that every request was captured. The companion [tests](../tests/test_phase12_operational_coverage.py) cover those boundaries.

## F1–F7 status

| Criterion | Current status | Gap |
| --- | --- | --- |
| F1 Independent fixtures | Incomplete | Design-axis independence has not been demonstrated for two applications per family. |
| F2 Scenario coverage | Incomplete | Positive and negative tests exist; family-level positive, negative, incomplete and ambiguous coverage and justified per-fixture omissions are not documented. |
| F3 Route coverage | Incomplete | The nested-tenant replay records Katana's root-only observation; OpenAPI hints supply the contract routes but do not show independent discovery. |
| F4 Unified ledger | Partial | Shared counters are tested; the requested per-event run ledger and stop-before-dispatch evidence are not yet in a Phase 12 report pack. |
| F5 Kill switch | Incomplete | No measured stop-latency distribution or in-flight note. |
| F6 Outcomes | Incomplete | Codes and failure-stage vocabulary are defined for offline reports; live outcomes have not been classified across the fixture matrix. |
| F7 Reproducibility | Partial | The offline analyzer hashes its input; a fixed multi-run fixture pack and versioned end-to-end results do not yet exist. |

**Exit status: Phase 12 incomplete.** The controlled [unauthenticated-baseline replay](phase12-nested-tenant-diagnostics.md#controlled-follow-up-unauthenticated-same-resource-baseline) reached E2 on one existing object-read fixture, while route acquisition still depended on imported hints and the profile. The remaining F1–F7 gaps should be resolved before a generalization or discovery-rate claim. Existing candidate logic, unattended allowlist, and AI isolation remain unchanged.

The first live [nested-tenant run](phase12-nested-tenant-first-run.md) found only the root route and produced no hypothesis. Its earliest failure was route discovery; default profile binding was also incomplete. This run preserves the failure before any fixture or profile adjustment.
