# Phase 12: Nested-tenant first live run

This is one preserved baseline run against the existing loopback-only [nested-tenant fixture](../fixtures/positive_chain/nested_tenant_idor.py). The CLI used Katana, the default `auto` profile, fallback reasoning, deterministic continuation, no RAG, no model generation, a 45-request scope budget and no imported route hints. The fixture source, candidate logic and profiles were not changed. The private full report and hash-chained audit remain outside the repository; their SHA-256 digests are in the [evidence summary](../reports/phase12/nested-tenant-live-evidence.json). The sanitized [analyzer input](../reports/phase12/nested-tenant-live-input.json) and [assessment](../reports/phase12/nested-tenant-live-assessment.json) can be replayed without the original server port.

## Observed outcome

| Measure | Result |
| --- | --- |
| Katana | Completed; one root-URL finding |
| Declared contract operations | Four, from fixture source |
| Declared operations in scanner findings | Zero of four |
| Hypotheses / confirmations | Zero / zero |
| Object-read contract diagnostic | Abstained; `profile.idor_workflow` missing |
| Final shared request count | Two: one Python preflight, one Katana |
| Per-request lifecycle ledger | Unavailable |

**Earliest failing stage: `route_discovery` (`ABS_NO_ROUTE`).** The scanner finding contained only `GET /`; it did not surface registration, login, creation or object-read routes. The independent profile-binding failure (`profile.idor_workflow` missing) would also prevent a hypothesis if those routes were supplied. No validation was attempted, so this run cannot evaluate object-read confirmation or evidence grade. The analyzer compares supplied scanner findings with a declared operation inventory independently read from the fixture source; it does not prove scanner completeness for arbitrary applications. Python per-route observations were unavailable, so the reported four missing routes are specifically missing from the supplied scanner findings.

The top-level `scope` in the private CLI report is an early snapshot with zero requests; final `metrics.scope` and the audit record two dispatched requests. The committed assessment uses the final scope counts. This reporting inconsistency needs its own fix before treating top-level scope as a final ledger. The audit records opaque path IDs and lacks the full attempted/dispatched/completed event set, so the Phase 12 event-ledger status remains unknown. The analyzer's `reconciled` request-count result means only that the final per-component counts add to the final total.

The fixture's create route is tenant-prefixed and its response nests ownership under `payload.ownership.principal.id`. It still uses the same bearer-session mechanism and a direct owner-ID equality check as earlier object-read fixtures. The tenant name is fixed in the route; the server does not enforce tenant membership. This is useful route and response-shape variation, but it is **not yet evidence of an independent tenant authorization model**.

The analyzer currently treats event list order as authoritative for lifecycle order. It does not validate `ts` format or chronology; no such lifecycle ledger was available for this run. Phase 12 F1–F7 remain incomplete. The next experiment should address the observed route-discovery gap or introduce an independently sourced route artifact, while preserving this untouched first-run result.
