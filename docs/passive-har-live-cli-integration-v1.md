# Passive HAR and live CLI coexistence evaluation v1

**Run date:** 2026-12-23  
**Status:** one controlled loopback integration run

## Objective

Exercise the ordinary CLI with Katana and a same-origin HAR on one local application. Check source provenance, duplicate route records, passive-candidate isolation, separate profile-driven validation, report redaction, and request lifecycle accounting.

## Setup

The run used the existing positive-chain server implementation with a temporary root-page handler that exposed its registration and login forms and linked to the captured object. The endpoint and authorization behavior remained the fixture's existing behavior. No repository fixture file was changed.

A temporary explicit profile described both supported contracts for this fixture. It enabled profile-generated mass-assignment and cross-account-read hypotheses. This was a pipeline coexistence test, not an automatic profile-inference or unfamiliar-application evaluation.

The operator-supplied HAR held four same-origin interactions on the same server. Registration and login succeeded, object creation returned an identifier, and an authenticated GET of that object returned 200. The final GET response body was omitted from the HAR while retaining its status. A short interval between requests ensured the HAR's millisecond timing did not imply overlap.

The CLI ran with Katana, the explicit profile, fallback reasoning, batch validation, an exact loopback scope, and a 120-request budget. The HAR setup interactions occurred before the CLI run and therefore are outside the CLI request ledger.

## Results

| Area | Observed result |
| --- | --- |
| Scanner | Katana completed and the CLI ledger counted 3 dispatched scanner requests |
| Evidence sources | Findings included `katana`, `katana_html`, `har`, and `profile` |
| Passive candidate | One incomplete `multi_session_idor_read` candidate from response-to-path value flow |
| Passive candidate boundary | `validation_eligible=false` and `validation_dispatched=false` |
| Profile hypotheses | `mass_assignment_to_admin` and `multi_session_idor_read` |
| Confirmed profile chains | Both profile-generated chains confirmed independently of the passive candidate object |
| Exported report | Captured email, passphrase, and tested concrete object paths were absent |
| Request ledger | `complete`, with 17 attempt records, 16 dispatched requests, and 16 completed requests |

The passive candidate cited `OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED` and `FINAL_EFFECT_UNVERIFIED`. Its single captured principal did not establish a second authenticated principal, resource authorization boundary, or security effect. The separately created profile hypotheses were passed to validation. The mass-assignment confirmation is a different family from the passive IDOR candidate. The profile also produced an IDOR contract hypothesis from the explicitly supplied workflow.

An earlier exploratory capture on the tenant-membership fixture also varied the protected GET body and timing. Because those runs used a different fixture and changed timing alongside the body, they did not isolate the body effect. The paired same-fixture comparison is recorded in [passive-har-capture-robustness-v1.md](passive-har-capture-robustness-v1.md).

### Duplicate operation provenance

The ordinary finding report preserves separate records when sources describe the same method and route. For example, `POST /register` and `POST /login` each retained a `katana_html` record and a separate `har` record. The `GET /objects/{opaque}` route retained records from `katana_html`, `katana`, `har`, and `profile`. These records were not collapsed into one source-less finding. The passive candidate section also preserves its own HAR observation and operation references.

### Request accounting

The run recorded 17 unique request attempts. Sixteen were dispatched and completed. The remaining Katana attempt was marked `scope_denied` before dispatch for an inherited proxy endpoint, so it did not count against the HTTP dispatch total. This is why attempt count exceeds dispatch count while the ledger still reports complete lifecycle accounting. The 16 dispatched requests were one preflight request, three scanner requests, ten validator requests, and two unauthenticated baselines.

### Path redaction

The report replaced the captured object path and a later validator-created object path with the normalized route template. The same route-template replacement is covered by a focused unit test using a second concrete identifier at the same route. Redaction relies on the imported HAR's normalized route template and identifier-shaped segment heuristics. It cannot guarantee detection of an arbitrary secret embedded in a path segment that has no recognizable shape and no matching template evidence.

## Assessment

This run establishes that actual Katana findings, HAR observations, and explicit profile routes can coexist in the ordinary CLI report. It shows that passive value flow remains advisory while unrelated profile-generated mass-assignment validation proceeds. It also confirms that the run ledger accounts for every dispatch and records a scope-denied attempt separately.

It does not establish general scanner route coverage. The temporary root page deliberately exposed navigable links and forms, and the application contract was explicitly supplied. The run does not show that Katana independently discovers application semantics, that the passive candidate itself can be validated, or that arbitrary path secrets are always redacted.

