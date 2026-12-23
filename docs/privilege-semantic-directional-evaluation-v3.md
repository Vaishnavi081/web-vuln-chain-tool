# Directional semantic evaluation v3 plan

## Why this version exists

Version 2.1 used an exact direction-and-status key comparison. Its summary
reported six workflow false positives among seven paired cases. An audit of the
actual responses found that five of those six rows had the explicit
`insufficient` status. They were abstention outputs. The sixth was the
`identity/sessions` to `members/enroll` edge, which the constructed recorded
dependency directly supports. The old counter therefore represents six
non-exact rows, not six unsupported positive relationship claims.

The historical v2.1 output and scores remain unchanged. The post-run audit is
[`workflow-score-interpretation-audit.json`](../data/privilege_semantics_v2/results/workflow-score-interpretation-audit.json).
It identifies each direction and status that produced the historical count.

## Directional labels

The new ground truth gives each ordered pair its own label.

| Label | Meaning |
| --- | --- |
| `supported` | A recorded dependency supports this exact direction. |
| `contradicted` | Recorded evidence refutes this exact direction. |
| `unknown` | Available evidence neither supports nor refutes this exact direction. |

The reverse direction is adjudicated independently. A supported `A → B` does
not imply that `B → A` is contradicted. A contradicted `A → B` receives a
supported `B → A` label only where an observed dependency directly supports
that reverse direction. Unknown directions have no decisive evidence refs.

The v3 labels are in
[`data/privilege_semantics_v3/directional_ground_truth.json`](../data/privilege_semantics_v3/directional_ground_truth.json).
It has ten cases and 22 ordered direction rows. The previous nine cases retain
their v2 labels in the v2 files. V3 maps the constructed supported example to
supported-forward and unknown-reverse. It maps the constructed reverse-flow
example to contradicted-forward and supported-reverse using the same explicit
dependency ID. Other possible, insufficient, and ambiguous v2 pairs map to
unknown in each direction. The new tenant-membership scanner case is unknown
in both directions because scanner route and form metadata do not contain a
recorded producer-consumer dependency.

V3 labels were prepared after the v2.1 evaluation. The existing results were
not rescored. These labels derive from the case evidence, the previous frozen
ground truth, and the explicit constructed dependency records. Freeze them
before any v3 model run. The scoring helper is
[`benchmarking/privilege_semantic_directional_v3.py`](../benchmarking/privilege_semantic_directional_v3.py).
It reports supported and contradicted claims, correct and incorrect
abstentions, omitted directions, and unadjudicated directions separately.
An unadjudicated direction is held outside the score until evidence is
reviewed.

## Independent scanner evidence

The semantic research now references two scanner-captured local applications
with distinct workflows. The first is the nested workspace-membership mass
assignment fixture recorded in
[`live-candidate-discovery-evaluation-v1.md`](live-candidate-discovery-evaluation-v1.md).
The second is the tenant-membership IDOR fixture recorded in
[`live-candidate-discovery-evaluation-v2.md`](live-candidate-discovery-evaluation-v2.md).

The second capture observed four expected operations through route and form
metadata. It dispatched the read route without a session and received 401. It
did not capture the create response, resource identity, or a cross-account
read. Passive discovery abstained because object and owner evidence were
absent. This extends scanner evidence across two local applications. It does
not establish multi-application relationship discovery or exploit-chain
verification.

## Next experiment boundary

No v3 model call has been made. The v3 directional labels clarify scoring. The
current corpus still needs additional independent applications and richer
captured transactions before a new paired Gemini comparison. Future workflow
false-positive analysis must distinguish a positive proposal from an
`unknown` or abstaining result, and must retain provider, network, invalid JSON,
local schema, and semantic failure categories separately.
