# Live candidate discovery v2

## Scope

This is a scanner-only evaluation on the local Phase 12 tenant-membership
fixture. The fixture uses active workspace memberships and a record-workspace
authorization relationship. It is a separate application from the
membership-access mass-assignment fixture used in live discovery v1. The
v1 capture and this run are independent local scanner captures of different
application workflows.

Ground truth was prepared from
[`fixtures/phase12/tenant_membership_idor.py`](../fixtures/phase12/tenant_membership_idor.py)
before scanning. The expected relationship is a create-to-read IDOR candidate
pair. It describes what the passive candidate generator should consider. It
does not assert that scanner evidence proves a data dependency or a
vulnerability.

## Run method

The existing scoped runner started a local fixture, ran Katana through the
request proxy, normalized scanner and HTML-form observations, and froze the
profile-free discovery snapshot before loading the explicit
[`tenant-membership-profile.yaml`](../fixtures/phase12/tenant-membership-profile.yaml).
No candidate was available for validation, so the runner sent no validation
requests. No model call was made.

The raw JSONL, discovery snapshot, assessment, and pre-run ground truth are in
[`data/live_candidate_discovery_v2/`](../data/live_candidate_discovery_v2/).

## Result

| Stage | Result |
| --- | --- |
| Scanner dispatch | 5 requests dispatched and completed. The scanner issued the protected read as `GET /vault/records/sample`, which returned 401. It did not dispatch the three POST operations. |
| Route and form normalization | All four expected operations were represented. Registration, session, and record-creation fields came from reachable HTML forms. No observations were dropped. |
| Candidate discovery | Zero proposals. One expected create-to-read relationship abstained with `OBJECT_ID_FIELD_ABSENT` and `OWNER_FIELD_ABSENT`. |
| Profile binding | The reviewed profile was read after discovery. No candidates were available to bind. |
| Validation | Not run. Zero requests were sent after discovery. |

The observation contains the operations but lacks the runtime record identity,
owner evidence, and a captured producer-to-consumer event between create and
read. The earliest failure is candidate discovery. This run adds a second
scanner-captured local application to the semantic research corpus and records
where the unauthenticated scanner boundary leaves resource evidence unknown.

The explicit source of the one abstention is recorded in
[`assessment.json`](../data/live_candidate_discovery_v2/runs/tenant-membership-live-01/assessment.json).
The scanner request ledger reconciles five dispatches and five completions.
It also records one denied out-of-scope proxy attempt that was not dispatched
or counted against the target budget.
