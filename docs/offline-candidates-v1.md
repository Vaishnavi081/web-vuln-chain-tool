# Offline candidate proposals v1

`evidence.candidates.generate_offline_candidates` consumes an operation
inventory and its contract readiness result. It returns at most eight
proposals per enabled family. It creates no HTTP steps, makes no requests, and
does not feed the live validator.

The first rule looks for two distinct same-origin POST operations. One has
identity, password, and privilege-shaped field names, and the other has
identity and password field names. This may suggest a registration and login
relationship. The second rule looks for same-origin POST and GET operations
whose response field names suggest an object ID and an owner reference. This
may suggest an object ownership relationship. Field names are cues only.
They do not establish operation purpose, accepted fields, ownership, an
authorization boundary, or a vulnerability.

Each proposal contains a stable ID, referenced operation IDs, supporting
observation IDs, the relevant existing contract ID, unresolved prerequisites,
and reason codes. The status is always `incomplete`. A final effect remains
unverified, and no proposal can be executed as a chain hypothesis.

These rules are deliberately small. They demonstrate that the evidence
inventory can produce reviewable relationships without a profile. They do
not provide general discovery coverage. The first controlled offline
evaluation is documented in [Candidate Evaluation v1](candidate-evaluation-v1.md).

The explainable v1.1 analysis and separate holdout results are documented in [Candidate Generation v1.1](candidate-generation-v1.1.md).
