# Capability and precondition vocabulary

This is the vocabulary implemented by the current offline graph. It is a
schema, not a claim that scanner output contains these annotations.

## Matcher contract

Each reviewed capability or precondition is a JSON object with a required
non-empty `object_type` and optional `identity` and `name` fields:

```json
{"object_type": "session", "identity": "user", "name": "jwt"}
```

The matcher lowercases and trims all three fields, then compares the exact
tuple `(object_type, identity, name)`. Missing fields become empty strings.
There is no closed enum in code: `session`, `token`, `account`, `row`, `file`,
and `admin_access` are annotation vocabulary choices that must be justified by
the source evidence. A capability matches only an identical precondition tuple;
shared host, class, URL, or path is not a capability match.

## Finding-class guidance for the first annotation pass

These are annotation prompts for human review, not automatic rules:

| Finding class | Possible capability produced | Possible precondition required |
| --- | --- | --- |
| `exposure` | `token:user:<name>`, `file:public:<name>`, or `row:public:<id>` | none or an access condition stated by the evidence |
| `authn` | `session:user:<name>` | `token:user:<name>` or account state, only when documented |
| `session` | `session:user:<name>` or `session:admin:<name>` | an account or authentication state, only when documented |
| `authz` | `admin_access:user` or `row:private:<id>` | matching session/account state, only when documented |
| `injection` | a sink-specific capability such as `row:query:<name>` | an input or reachable sink, only when documented |
| `configuration` | none by default | none by default |

The current code does not infer these mappings. A human annotation must include
the exact tuple and remain marked `human_review_required` until reviewed.

## Goal limitation

`propose_chains` defaults to filtering goals by finding class (`authz`, `session`,
or `data_flow` for the selected objective). It now also accepts an optional
`goal_capability` predicate (`goal_mode: "capability"`) to require an explicit
terminal `capabilities` tuple, and reports `choke_points` across candidate paths.
Capability-goal results use `schema_version: 2`; class-goal results use version 1.
Custom `progression_rules` are accepted by the Python `build_graph` API and
the offline `chain build --progression-rules` CLI option. The offline
`chain propose --goal-capability` option selects an explicit terminal
capability. These inputs remain candidate-only and require reviewed source
annotations to support a meaningful capability path.
Without reviewed capability annotations on saved scanner findings, class-based
mode remains the fallback and `capability_transfer` edges remain zero.

## Current saved-data coverage

The corrected saved scan has 120 `configuration` findings and no reviewed
capability or precondition annotations. Its graph therefore has zero
`capability_transfer` edges. The Basket IDOR positive-control fixture has
case-specific annotations and is stored separately. This saved-scan boundary
does not show that the matcher is inactive.
