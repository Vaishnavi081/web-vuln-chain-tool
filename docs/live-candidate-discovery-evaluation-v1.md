# Live candidate discovery evaluation v1

## Purpose and boundary

This evaluation connects one scoped Katana run to the existing passive candidate generator. It keeps the discovery output profile-free and immutable before loading the application profile. Candidate generation, contract logic, and the unattended allowlist were not changed.

The target was the existing nested-membership mass-assignment fixture. This is a controlled integration run on a known fixture. It does not establish generalization to an unfamiliar application.

The expected operations and relationship were recorded in [the ground-truth file](../data/live_candidate_discovery_v1/membership_access_ground_truth.json) before the scanner run. The labels were prepared from the fixture route handlers and positive behavior, independently of candidate output. The evaluation records the ground-truth digest in its report.

## Evaluation sequence

1. Katana ran against the loopback fixture through the scoped scanner proxy, and its raw JSONL output was preserved.
2. The existing normalizer produced observations and an operation inventory. Katana-derived HTML form findings retain `scanner_output` provenance and `reported` verification state.
3. The profile-free passive candidate generator ran against that inventory. The result was written to a frozen artifact.
4. Ground truth was scored against the frozen result.
5. The explicit fixture profile was loaded after the freeze. The runner assessed contract readiness and candidate binding.
6. No validation requests were made. Passive candidates remain ineligible until a reviewed recipe, scope review, intent review, and per-step approval exist.

## Run result

| Stage | Result | Evidence |
| --- | --- | --- |
| Raw scanner acquisition | All 3 expected contract route strings appeared in the raw scanner output. Katana issued 2 scoped requests. | The root page exposed two forms and a link. The scanner dispatched `GET /` and `GET /workspace/operations/overview`. |
| Method-specific dispatch | 1 of 3 expected contract operations was dispatched. | The protected `GET` returned 401. Neither `POST /members/enroll` nor `POST /identity/sessions` was issued. |
| Normalization | 3 of 3 expected operations and their expected request-field metadata were present. 5 normalized findings became 5 observations, with none dropped. | The registration form retained `handle`, `passphrase`, and `membership.access`. The login form retained `handle` and `passphrase`. |
| Passive discovery | 0 proposals. 0 matches, 0 false positives, 1 abstained observable label, and 0 unexplained misses. Recall was 0 of 1. Precision is undefined with no proposals. | The earliest failure stage was `discovery`. The exact labelled registration/login pairing was rejected with `PRIVILEGE_FIELD_ABSENT`. |
| Profile binding | No candidates were available to bind. Profile readiness showed the configured operations and reported privilege field as observed metadata. | `profile_binding.status` is `no_candidates`. The profile was loaded after the frozen discovery artifact. |
| Deterministic validation | Not run. | No candidate was validation-eligible, and zero requests were sent after discovery. |

The required nested field is present in the scanner evidence and survives normalization. The current passive candidate generator recognizes a fixed set of privilege field names and does not classify `membership.access` as one of them. It explicitly abstained on the labelled pair during candidate discovery. This is a candidate-construction limitation. It does not indicate an acquisition or normalization failure, and the candidate generator was left unchanged. The captured run predates a later reason-code correction. Its `PRIVILEGE_FIELD_ABSENT` code is retained in the historical run artifact. The current analyzer distinguishes a present but unrecognized field as `PRIVILEGE_SIGNAL_UNRECOGNIZED`.

The scope ledger is complete. The scanner consumed 2 of the 300 available request slots, and the budget was not exhausted. The ledger also records a denied out-of-scope proxy probe to `http://burpsuite:80/`. That attempt was blocked and did not count as a dispatched request. After the scanner returned the expected responses, the fixture logged a connection reset while waiting for another request. Both completed scanner requests are recorded successfully in the ledger.

## Artifacts

The canonical final run is [membership-access-live-03](../data/live_candidate_discovery_v1/runs/membership-access-live-03/).

- [Raw Katana JSONL](../data/live_candidate_discovery_v1/runs/membership-access-live-03/katana.jsonl)
- [Frozen profile-free discovery output](../data/live_candidate_discovery_v1/runs/membership-access-live-03/discovery-frozen.json)
- [Scored assessment and scoped request ledger](../data/live_candidate_discovery_v1/runs/membership-access-live-03/assessment.json)
- [Pre-run ground truth](../data/live_candidate_discovery_v1/membership_access_ground_truth.json)

The earlier run directories are retained. Run 01 predates the provenance correction for Katana-derived HTML findings. Run 02 has corrected provenance but predates explicit accounting of exact rejected labels as abstentions. Both have the same frozen candidate result as run 03. Run 03 is canonical for interpretation.

## Assessment

The runner establishes that real raw scanner output can feed the passive inventory and candidate path without profile leakage. It also separates route and form evidence from actual scanner dispatches, and reports the discovery abstention before profile binding or validation.

The result is narrow. It evaluates one known fixture and one labelled relationship. It does not provide a meaningful population-level precision estimate, test an unfamiliar application, or show that a candidate survives profile binding and validation. Those stages remain unproven for this relationship because discovery produced no proposal.

The new provenance classification and stage-attribution tests are in [the runner tests](../tests/test_live_candidate_discovery_eval.py) and [the operation inventory tests](../tests/test_operation_inventory.py).
