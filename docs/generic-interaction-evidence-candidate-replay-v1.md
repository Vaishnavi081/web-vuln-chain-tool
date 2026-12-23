# Generic interaction evidence to candidate replay v1

## Scope decision

This step treats interaction capture as a recorder for an explicitly
authorized, operator-selected workflow. The recorder does not infer or execute
workflows autonomously. That boundary keeps this work focused on translating
recorded interactions into passive candidates.

Only the value extraction and candidate handoff are generic in this step. The
local test harness still executes one explicitly declared tenant-membership
flow. A product-grade general workflow recorder is not implemented. The
fixture, profile, ground truth, and validation contract were unchanged. The
prior scanner-only run and the first interaction capture remain preserved as
pre-change evidence.

## Generic value-flow evidence

The capture runner now records one-run HMAC references for scalar response
values and request-path segments. Raw response values, credentials, tokens,
object keys, and bodies are never written. The same HMAC key is used only
within the run and is discarded afterward.

[`evidence/interaction_links.py`](../evidence/interaction_links.py) derives a
link when one recorded response value and one request path segment share an
opaque reference, the producer completed before the consumer started, the
operations are distinct, and their origins agree. It uses no route or field
name list to select an identifier. Ambiguous repeated producers and
overlapping or unordered requests produce no link. Tests cover both cases.

Candidate generation accepts this evidence only for its existing create/read
IDOR family and only when the linked operation contexts contain distinct
principal references. The resulting proposal stays `incomplete` and
ineligible for validation. It retains three unresolved questions

- Whether the repeated value is an object reference or another workflow token
- Whether the reading principal is outside the resource's authorization boundary
- Whether the observed read violates the application's intended access policy

No allowlist expansion or validation behavior changed.

## Replay of the original frozen capture

The earlier interaction capture `tenant-membership-live-02` had zero
candidates because its field-name gates did not recognize `record.key` and
`record.audit.createdBy.subject`. Its frozen discovery and interaction
artifacts were not rewritten. The revised candidate stage replayed those exact
hash-identified inputs and emitted one incomplete candidate matching the
pre-capture relationship label, with zero false-positive candidates and zero
validation requests.

The replay artifact is
[`candidate-replay-v1.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-02/candidate-replay-v1.json).
It records the input hashes. This replay demonstrates candidate translation
from the stored resource-relationship evidence. That earlier capture's
same-resource claim had been assembled by its controlled capture runner, as
documented in the original report.

## Generic recorder run

The follow-up run `tenant-membership-live-03` used the value-occurrence
extractor against a fresh execution of the same predeclared six-request
workflow. It generated one unique response-to-path link from recorded values
and timing, with distinct owner and actor principal contexts. The frozen
artifacts are in
[`data/live_candidate_discovery_v3/runs/tenant-membership-live-03/`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-03/).

| Stage | Result |
| --- | --- |
| Bounded interactions | Six requests dispatched and completed within the six-request budget. |
| Generic value-flow derivation | One unique response-to-path link. No fixture field-name rule selected it. |
| Candidate discovery | One incomplete multi-session IDOR candidate matched the pre-capture relationship label. |
| False-positive candidates | Zero on this single controlled case. |
| Profile and validation | Not run. |

The separate candidate replay for this generic capture is
[`candidate-replay-v1.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-03/candidate-replay-v1.json).
The candidate keeps the authorization boundary and security impact unresolved.
The sanitized occurrence ledger is in
[`interaction-capture.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-03/interaction-capture.json),
and the pre-scoring inventory and candidate snapshot is
[`discovery-frozen.json`](../data/live_candidate_discovery_v3/runs/tenant-membership-live-03/discovery-frozen.json).

## Interpretation and limits

This is an integration result on one controlled local fixture. The workflow
was provided to the recorder, and the ground truth comes from the same fixture
design. The result does not demonstrate scanner-discovered interaction
execution, autonomous workflow inference, generalization to unfamiliar
applications, or a verified vulnerability. The generic extractor may also
correlate a workflow token passed into a path. Candidate status therefore
remains incomplete until the resource semantics and authorization boundary
are established.

The original frozen run still records the pre-change abstention. The new
replay and capture demonstrate that exact transaction value flow can now
produce a reviewable candidate without field-name-specific cues. Phase 12
remains incomplete pending negative and ambiguous end-to-end cases and the
remaining operational criteria.

## Tests and reproduction

The relevant checks are in
[`tests/test_interaction_links.py`](../tests/test_interaction_links.py),
[`tests/test_resource_relationships.py`](../tests/test_resource_relationships.py),
[`tests/test_capture_tenant_membership_workflow.py`](../tests/test_capture_tenant_membership_workflow.py),
and
[`tests/test_replay_interaction_candidate_discovery.py`](../tests/test_replay_interaction_candidate_discovery.py).
The full suite passed with 910 tests passed and 6 skipped. Ruff checks passed.

Capture a fresh run in a new directory

```sh
.venv/bin/python benchmarking/capture_tenant_membership_workflow.py \
  --output-dir data/live_candidate_discovery_v3/runs/tenant-membership-live-04
```

Replay the original frozen capture without issuing requests

```sh
.venv/bin/python benchmarking/replay_interaction_candidate_discovery.py \
  --output data/live_candidate_discovery_v3/runs/tenant-membership-live-02/candidate-replay-v2.json
```
