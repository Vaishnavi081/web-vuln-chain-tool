# Authorization Grant Evidence v1

## Scope

This adds a narrow typed evidence path for an explicit resource-share
operation. It runs in ordinary profile-independent `--har` analysis and keeps
grant evidence advisory. It does not add a validation family or make an
authorization-policy conclusion.

The supported shape is a successful `POST /api/shares` with `document_id`,
`account_id`, and `permission: read`, followed by a response with
`share.state: active`. The account identifier must match an unambiguous subject
in a successful HAR authentication response. The same resource identifier must
appear in a successful `POST /api/documents` response and a later
`GET /api/documents/{id}` request. The grant request must be authenticated and
must complete before the read starts.

The report records opaque references for the grantor, grantee, resource, and
reader. `reader_relation_to_grant` can be `grantor`, `grantee`,
`other_authenticated_principal`, or `unknown`. It records the permission, grant
response status and state, read status, timing order, and any matching
revocation observed in the HAR. `none_observed_in_har` means that the capture
contains no matching revocation event. It does not prove that no revocation or
other policy change occurred outside the capture.

Every record has status `inferred` and entitlement `unknown`. A successful
grant response and a matching principal reference are evidence about the
recorded workflow. They do not prove that the application consistently
enforced the grant or that an unlisted reader lacked another access basis.

## Paired evaluation

The independent fixture is
[`resource_share_grant_acl.py`](../fixtures/phase12/resource_share_grant_acl.py).
Its predeclared application contract is
[`grant-ground-truth.json`](../data/authorization_boundary_eval_v1/grant-ground-truth.json).
The contract says that only the document creator and the active read grantee
are entitled to read.

The evaluator runs the same four contexts in two modes. In `enforced` mode, a
reader must be the creator or grantee. In `unscoped_vulnerable` mode, any
authenticated user can read once any grant exists. Ground-truth labels are used
only by the evaluator and are not provided to normalization or candidate
analysis. Each mode uses twelve bounded loopback requests.

| Mode and context | Observed status | Grant relation | Candidate result |
| --- | ---: | --- | --- |
| Enforced, creator | `200` | Grantor | No candidate |
| Enforced, shared reader | `200` | Grantee | No candidate |
| Enforced, unshared reader | `403` | Other principal | No candidate |
| Enforced, anonymous | `401` | Unknown | No candidate |
| Vulnerable, creator | `200` | Grantor | No candidate |
| Vulnerable, shared reader | `200` | Grantee | No candidate |
| Vulnerable, unshared reader | `200` | Other principal | One incomplete advisory candidate |
| Vulnerable, anonymous | `401` | Unknown | No candidate |

The candidate reason is `INFERRED_READ_OUTSIDE_CAPTURED_GRANT`. It retains
`authorization.grant_capture_completeness`,
`authorization.alternate_access_paths`,
`authorization.documented_entitlement`, and
`effect.policy_violation_confirmation` as missing prerequisites. It remains
validation-ineligible. Its observation list and grant-inference ID link the
create, grant, and read records. The general resource-relationship assessment
remains `unknown` because the older exact-response recurrence is ambiguous.
The analyzer made zero authorization-policy conclusions in either mode.

The actual grant request adds a second request-body occurrence of the document
identifier. The older response-to-path inference therefore abstains because
the recurrence has multiple consumers. The separate grant inference still
links the create response, grant request, and later read path. This is a
documented limitation of the older resource-identity path and is preserved in
the result artifacts.

Saved results are
[`grant-results.json`](../data/authorization_boundary_eval_v1/grant-results.json)
and
[`grant-vulnerable-results.json`](../data/authorization_boundary_eval_v1/grant-vulnerable-results.json).
The `4/4` status match in each file measures fixture behavior against that
mode's declared response expectations. It does not count authorization
decisions by the analyzer.

## Reproduction and limits

```sh
python -m benchmarking.authorization_grant_evidence_eval_v1 \
  --mode enforced --output /tmp/grant-enforced.json
python -m benchmarking.authorization_grant_evidence_eval_v1 \
  --mode unscoped_vulnerable --output /tmp/grant-vulnerable.json
```

The raw HAR files are temporary and removed after analysis. The result files
contain no target origin, credentials, account identifiers, or document IDs.
No profile, model provider, RAG service, or validation request is used.

The narrow parser relies on the documented route and field shape above.
Generalized grants, groups, inherited permissions, public links, expiration,
revocation outside the capture, and other authorization mechanisms remain
unresolved. The candidate is a discovery lead for investigation, not proof of
an authorization defect.
