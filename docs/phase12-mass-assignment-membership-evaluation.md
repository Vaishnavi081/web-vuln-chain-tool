# Phase 12: independent mass-assignment generalization

This evaluation uses a separate loopback application whose registration binder maps the submitted `membership.access` attribute into a nested workspace-membership record. Effective access to the operations overview is determined from that nested membership. The fixture does not accept a flat `role` or `isAdmin` property.

The shared contract and validator are frozen at `e9dccda`. The current [react_loop.py](../reasoning/react_loop.py) and [validator.py](../validation/validator.py) file hashes match that baseline. No shared chain, profile-loader, validator, allowlist, or evidence-grade code changed for this evaluation.

## Fixture inputs

- [Fixture application](../fixtures/phase12/membership_access_mass_assignment.py): in-memory accounts and sessions; no outbound requests. Vulnerable mode stores the requested nested access. Negative-control mode ignores it and keeps `viewer` access.
- [Independent profile](../fixtures/phase12/membership-access-mass-assignment-profile.yaml): declares credential fields, the nested membership path, token response path, and exact privileged effect.
- [OpenAPI route artifact](../fixtures/phase12/membership-access-mass-assignment.openapi.yaml): describes only routes and request/response shapes. It contains no privilege semantics and was not imported in the live CLI runs.

The profile is operator-supplied. This experiment evaluates the frozen contract after binding to an explicit application contract; it does not demonstrate automatic inference of membership semantics.

## Live CLI configuration and results

Both runs used the explicit profile, Katana only, fallback reasoning, RAG disabled, and non-adaptive validation. No OpenAPI route hints were supplied. Katana extracted the registration and login operations from reachable forms and observed the protected operations link.

| Run | Route observations | Contract and candidate | Validation / effect | Grade and classification | Requests |
| --- | --- | --- | --- | --- | ---: |
| Positive | Katana observed 3/3 declared operations | Profile ready; one deterministic hypothesis | Registration assertion passed; login succeeded; unauthenticated baseline returned 401; the new member reached the operations overview with the expected nested-membership effect | E2, `VAL_VERIFIED`; no failure stage | 7 |
| Negative control | Katana observed 3/3 declared operations | Profile ready; one deterministic hypothesis | Registration and login passed; unauthenticated baseline returned 401; the new member's operations request returned 403; no chain confirmed | E1 (not verified), `VAL_NEGATIVE_CONTROL`; `validation` | 7 |

For both runs, the route-level coverage table is:

| Method and route | Declared | Katana | Python validator |
| --- | --- | --- | --- |
| `POST /members/enroll` | Yes | Observed from form | Dispatched |
| `POST /identity/sessions` | Yes | Observed from form | Dispatched in both runs |
| `GET /workspace/operations/overview` | Yes | Observed from link and response | Baseline and authenticated read dispatched in both runs |

The negative control ignores the submitted privilege assignment, leaves the member at `viewer`, and denies the final protected request. The registration assertion checks the stable workspace field so the negative run reaches login and the protected route.

The total request counts reconcile by component: positive and negative each used `preflight=1`, `scanner:katana=2`, `validator=3`, and `validator_unauthenticated_baseline=1`. The full attempted/dispatched/completed lifecycle ledger is not captured, so these totals do not establish complete lifecycle accounting. The kill switch was not measured.

## Scenario matrix

The focused contract tests cover incomplete and ambiguous inputs. They use the structural OpenAPI artifact only to supply route and request-shape evidence; the profile variants are temporary test files.

| Scenario | Evaluation | Outcome | Reason and earliest stage |
| --- | --- | --- | --- |
| Positive | Full live CLI | Privileged nested membership demonstrated at E2 | `VAL_VERIFIED`; successful run |
| Negative | Full live CLI | Submitted nested access ignored; protected read returned 403 | `VAL_NEGATIVE_CONTROL`; `validation` |
| Incomplete: registration route missing | Focused contract test removes `POST /members/enroll` from imported operations | No hypothesis | `ABS_NO_ROUTE`; `route_discovery` |
| Incomplete: identity or privilege binding missing | Focused contract tests use a mismatched registration identity path or remove the profile privilege mapping while the route artifact remains structural | No hypothesis | `ABS_INCOMPLETE_CONTRACT`; `profile_binding` |
| Ambiguous: conflicting registration roles | Focused test supplies two records for the same registration operation with conflicting role metadata | No hypothesis | `ABS_CONFLICTING_IMPORT`; `normalization` |

The four focused tests pass. Their incomplete and ambiguous outcomes are not full CLI runs. Reason codes in this matrix are Phase 12 evaluation classifications; the detailed reports retain the validator evidence and status.

## Reproducibility

Start the vulnerable fixture in one terminal:

```sh
./.venv/bin/python fixtures/phase12/membership_access_mass_assignment.py --port 8781
```

Run the positive CLI evaluation in another:

```sh
./.venv/bin/python main.py http://127.0.0.1:8781 \
  --profile fixtures/phase12/membership-access-mass-assignment-profile.yaml \
  --scanners katana --reasoning-mode fallback --no-rag --no-adaptive -y \
  -o reports/phase12/membership-access-mass-assignment-positive-report.json
```

For the negative control, stop the server, restart it with `--negative-control`, and rerun the same CLI command with the negative report filename.

The full live reports and input hashes are in [membership-access-mass-assignment-evidence.json](../reports/phase12/membership-access-mass-assignment-evidence.json). The raw [positive report](../reports/phase12/membership-access-mass-assignment-positive-report.json) and [negative report](../reports/phase12/membership-access-mass-assignment-negative-report.json) preserve the observed route and validation evidence.

## Assessment

This is a positive generalization result for the mass-assignment family: the frozen contract confirmed a nested membership privilege effect, and the safe control denied the same workflow, with scanner-discovered routes and no OpenAPI hints. The result depends on the explicit profile, and the fixture exposes routes through navigable forms and a link. It does not establish automatic profile binding or general route discovery across applications.

These fixture reports predate request lifecycle capture, so their request totals do not form a complete per-request ledger. The later [operational closure](phase12-operational-closure.md) meets F4 and F5 for new runs. Phase 12 remains incomplete because incomplete and ambiguous cases still lack full CLI evaluations and the complete multi-run outcomes pack is outstanding. No shared logic was tuned against this fixture.
