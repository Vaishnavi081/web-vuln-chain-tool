# Phase 12: tenant-membership IDOR generalization

This evaluation froze the shared IDOR validator at [`e9dccda`](https://github.com/Vaishnavi081/web-vuln-chain-tool/commit/e9dccda). It added a separate fixture and an independently authored profile and route artifact. No shared candidate, validator, allowlist, or evidence-grade code changed for this experiment.

## Authorization model

The fixture assigns each new principal an active workspace membership. A record is created in the owner's workspace and stores that workspace separately from the creator identity. The vulnerable policy checks only that the requester has some active workspace membership; it omits the relationship check between that membership and the record workspace. The negative-control mode requires the record workspace to appear in the requester's active memberships.

The vulnerable and negative-control authorization paths do not compare `record.creator` with the current principal ID. Creator identity is returned as evidence for the existing cross-account contract, while access is governed by workspace membership. The owner and actor receive different workspace memberships in every run.

The independent profile uses the fixture's `handle` and `passphrase` registration fields, custom `Session` token prefix, `session.subject.key` principal field, and nested record response paths. The OpenAPI artifact declares four HTTP operations and their request shapes without declaring authorization semantics. The profile and OpenAPI file were authored for this fixture rather than adapted from the nested-tenant profile.

## Live run sequence

All runs used the existing bounded CLI, the same fixture source and scanner settings, and the established deterministic Phase 12 controls (fallback reasoning, no RAG or model-generated plans, and non-adaptive validation). The first run used the `auto` profile and no route import; later runs changed one diagnostic input at a time. No CLI code changed.

| Run | Route input | Profile | Scanner coverage | Hypotheses | Outcome |
| --- | --- | --- | ---: | ---: | --- |
| Default | Katana only | `auto` | 4/4 declared operations | 0 | `ABS_NO_PROFILE`, `profile_binding` |
| Routes only | Katana plus OpenAPI hints | `auto` | 4/4 declared operations | 0 | `ABS_NO_PROFILE`, `profile_binding` |
| Profile only | Katana only | Independent fixture profile | 4/4 declared operations | 1 | Confirmed E2, `VAL_VERIFIED` |
| Profile only, membership enforcement enabled | Katana only | Independent fixture profile | 4/4 declared operations | 1 | Actor read returned 403; 0 confirmed, `VAL_NEGATIVE_CONTROL` |

Katana extracted the three POST operations from reachable HTML forms and observed a concrete `GET /vault/records/sample`, which the coverage analyzer matched to `/vault/records/{record_key}`. The default run therefore passed route acquisition for this fixture and stopped at profile binding. Supplying OpenAPI hints without a profile did not change that result. Supplying the profile alone was enough for the existing contract to build and verify the chain; the successful run imported no OpenAPI routes.

The positive live run created a record under the owner's workspace, then read it using a second principal whose active membership was in a different workspace. The final response carried the owner identity and unique caption expected by the existing contract. The validator's same-resource unauthenticated request returned 401, and the chain report assigned E2. The negative-control run used the same profile and routes with workspace matching enforced; the actor received 403 and the chain was not confirmed.

## Separate evidence dimensions

The E2 value grades evidence for the proposed chain only. It does not summarize route discovery, candidate readiness, or operational telemetry. The assessment now includes `chain_evidence_grade` and `evidence_grade_scope: chain_evidence_only`; declared-route coverage, request-count reconciliation, and lifecycle-ledger status remain separate fields.

For the profile-only positive run, route coverage was 4/4 and request totals reconciled at 14: one preflight, five Katana requests, seven workflow requests, and one unauthenticated baseline. The audit recorded 14 request starts. The complete attempted/dispatched/completed lifecycle ledger remains unknown, so this is not an F4 pass.

## Membership-fixture scenario matrix

The focused suite now covers all four scenario classes for this fixture. The shared validator, fixture source, base profile, route artifact, and allowlist remain unchanged. Incomplete profile variants are temporary test inputs only.

| Scenario | Evaluation | Observed outcome | Reason / earliest stage | Evidence boundary |
| --- | --- | --- | --- | --- |
| Positive | Existing profile-only live CLI run | Cross-workspace read confirmed at E2; 4/4 declared routes observed | `VAL_VERIFIED` | Full live run; request lifecycle remains unknown |
| Negative | Existing live CLI run with workspace membership enforcement | Actor read returned 403; no chain confirmed | `VAL_NEGATIVE_CONTROL` | Full live negative control |
| Incomplete: missing read route | Focused contract-binding test with the required GET omitted from imported operations | No hypothesis constructed | `ABS_NO_ROUTE` / `route_discovery` | Isolated evaluator input; no validation requests |
| Incomplete: missing resource or principal identity | Focused validator integration tests with temporary profile paths that do not resolve | Candidate remains inconclusive; stops before unauthenticated baseline and final cross-workspace read (3 requests for missing resource key, 6 for missing principal ID) | `ABS_INCOMPLETE_CONTRACT` or `VAL_PRINCIPAL_UNCLEAR` / `validation` | Evaluation classification; validator evidence records an unresolved-variable dependency. Local fixture test, not a full CLI run; base profile is untouched |
| Ambiguous: conflicting read-operation roles | Focused contract test supplies duplicate imported metadata classifying the same GET as `object_read` and `workspace_catalog` | No hypothesis constructed | `ABS_CONFLICTING_IMPORT` / `normalization` | Synthetic contradictory metadata; no validation requests |

The incomplete and ambiguous cases verify fail-closed behavior at isolated pipeline boundaries. They do not establish scanner behavior for those inputs, and they are not counted as additional live CLI runs. The focused suite is [tests/test_phase12_tenant_membership_idor.py](../tests/test_phase12_tenant_membership_idor.py).

## Interpretation and remaining work

This is evidence that the frozen IDOR contract works on one distinct tenant-membership authorization model when the application-specific profile is supplied. It is stronger than a route or response-shape reskin of the direct-owner fixture. It does not establish discovery across unfamiliar applications generally, and the `auto` profile still abstains for this application.

The separate [run input, assessment, and evidence summary](../reports/phase12/tenant-membership-generalization-evidence.json) preserve hashes and outcomes for all four live runs. The focused tests additionally cover the incomplete and ambiguous cases described above.

Phase 12 remains incomplete. This fixture's four scenario classes are covered, but the incomplete and ambiguous cases are focused tests rather than full CLI evaluations. The later [operational closure](phase12-operational-closure.md) meets F4 and F5 for new runs; the historical reports here still lack per-request lifecycle events. Full CLI abstention cases and the fixed multi-family outcome pack remain outstanding.
