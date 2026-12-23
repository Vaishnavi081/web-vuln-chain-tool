# Phase 12: Nested-tenant controlled diagnostics

The untouched baseline is preserved in [the first-run record](phase12-nested-tenant-first-run.md). These follow-up runs used the same fixture source and live CLI, changing one input at a time before the combined run. The route file is a controlled OpenAPI artifact written from the fixture source; it is **not independent product documentation or scanner-discovery evidence**. The explicit profile is a reviewed diagnostic binding derived from that same fixture source. Neither was applied to the `auto` profile.

## Runs

| Experiment | Route artifact | Explicit profile | IDOR binding | Hypotheses | Confirmed |
| --- | --- | --- | --- | ---: | ---: |
| routes only | Yes | No (`auto`) | Abstained: `profile.idor_workflow` | 0 | 0 |
| profile only | No | Yes | Abstained: registration and session operations not observed | 0 | 0 |
| routes and profile | Yes | Yes | Ready | 1 | 1 |

Each experiment has sanitized analyzer input, analyzer result and a hash summary under [`reports/phase12/`](../reports/phase12/). Private raw CLI reports and audit files are retained under `/private/tmp`, referenced by SHA-256 in the summary files, and are not committed.

### Route artifact only

The live pipeline imported all four OpenAPI operation hints, in addition to the root target observation. The deterministic IDOR contract still abstained because `auto` did not provide `idor_workflow`. This isolates profile readiness as a remaining blocker after route import.

The saved Katana JSONL for the combined run records one request: `GET /`, answered with HTTP 404 and `{"error":"not found"}`. The fixture has no root handler, navigation links, HTML forms or JavaScript entry point; its operations are method-specific JSON handlers behind that root response. Katana therefore had no crawlable application path to the contract routes. The audit also records one proxy-generated attempt to `http://burpsuite:80`, denied by scope; it did not reach the fixture and is not counted as a fixture route observation. This run used Katana depth 3 and JavaScript crawling (`-jc`), but there was no successful page or script from which to extract more routes. No fixture changes were made.

### Profile only

Katana again observed only the root URL. Other findings did not establish `POST /identity/enroll` or `POST /security/sessions`; the contract diagnostic named those two missing observed operations. The explicit profile therefore did not produce a hypothesis. This isolates route acquisition as a remaining blocker when contract fields are supplied.

### Route artifact and profile

The existing IDOR contract became ready. The pipeline built one candidate, executed it, and reported one confirmed cross-account object read. The final evidence grade was **E1**, despite the final response carrying owner mismatch and marker assertions. Under the Phase 12 plan, E1 is not counted as a verified-chain success for allowlist confidence. This run shows the validator can reach the final effect when route hints and the reviewed contract are both supplied; it does not establish scanner discovery generalization, an independent tenant ownership model, or an E2 outcome.

The grade rule requires a strong passing assertion on the final confirmation event plus a distinct successful event marked `corroborated` or `independent_observation`. The final owner-ID equality and inequality assertions are both strong and pass. None of the seven validation events in this run has either corroboration marker, so `corroborated` is false and the result is E1. The grade is following its current evidence rule; the missing corroboration is the measured E1 gap. No grading rule was changed.

The validator currently assigns `independent_observation` only to an unauthenticated same-resource baseline that returns 401 or 403. The nested-tenant workflow does not request that baseline: its seven events are registration, login, owner create/read, actor registration/login, and final actor read. Some are distinct HTTP requests and two intermediate data assertions are strong, but none is eligible under the present corroboration rule without the explicit marker. Therefore the investigation found **no collected-but-unclassified eligible corroborator**. The current contract also contains no baseline request for this workflow, so the result is a missing evidence-collection path for E2, not an assertion-classification bug. No additional validation action or change to the grade threshold was applied.

This lineage is reproduced by focused sanitized tests in [test_evidence_grading.py](../tests/test_evidence_grading.py): seven events with passing final ownership assertions remain E1 without an independent marker; a successful unauthenticated 401 baseline carrying the marker qualifies for E2. This demonstrates the grading rule's behavior, not that the live nested-tenant run collected such a baseline.

All three reports show the final top-level `scope.total_http_requests` equal to `metrics.scope.total_http_requests` (2, 2, and 9 respectively). The original baseline remains untouched and still records its prior snapshot discrepancy. The current report does not include a complete attempted/dispatched/completed lifecycle ledger, so ledger completeness remains unknown. The audit does show the final dispatched request counts.

## Stage finding

The sequential evidence is:

1. Scanner-only baseline: route discovery misses the contract routes; default profile is also unbound.
2. Route import alone: operations become available through imported hints; profile binding remains the blocker.
3. Explicit profile alone: binding rules are present; required registration and login observations remain the blocker.
4. Both inputs: candidate construction and validation run; one E1 chain is reported.

The next gap is evidence quality and route acquisition. This diagnostic does not justify changing candidate logic. The fixture still uses bearer sessions and direct owner-ID equality; its tenant segment is fixed, so it is not counted as an independent tenant authorization design for F1. Phase 12 remains incomplete.
