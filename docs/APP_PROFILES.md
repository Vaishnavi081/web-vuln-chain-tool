# Application profiles

Use a built-in profile name or point `--profile` at a local JSON or YAML file.
Custom profiles describe application request conventions. For the IDOR workflow,
the profile alone is not route evidence. Matching route and method observations
must also be present in scanner, OpenAPI, or same-origin HAR input.

```yaml
adapter: records-api
registration_domain: example.test
registration_repeat_field: null
idor_workflow:
  register_path: /accounts
  login_path: /sessions
  create_path: /records
  object_path: /records/{record_id}
  email_field: email
  password_field: password
  auth_header: Authorization
  auth_prefix: "Bearer "
  token_path: session.token
  principal_id_path: session.account.id
  principal_role_path: session.account.role
  object_id_path: record.id
  owner_id_path: record.owner.accountId
  marker_path: record.tag
  marker_field: tag
```

The workflow sends JSON registration and login bodies using the configured
email and password field names. If `registration_repeat_field` is a string,
the same fresh password is also sent under that field. The configured token,
identity, object ID, owner ID, and marker paths are dotted JSON paths. The
object route must include one named `{parameter}` segment. The session token is
sent using the configured header and prefix.

Before proposing the IDOR workflow, the tool requires observed route records
for registration (`POST`), login (`POST`), object creation (`POST`), and object
read (`GET`). OpenAPI and same-origin HAR imports can provide these route
records. A custom profile alone is not treated as route evidence.

The test accounts and unique marker are generated for each run and held in
memory. Reports retain placeholders for these values. The live run still uses
the existing authorization disclaimer and request review controls.

Example:

```sh
./.venv/bin/python main.py https://authorized.example \
  --profile ./my-app-profile.yaml \
  --openapi ./openapi.yaml \
  --har ./same-origin-capture.har
```

HAR import keeps only entries whose origin exactly matches the target scheme,
host, and port. Both importers retain route/method and bounded parameter names,
while dropping query values, body contents, cookies, and authorization values.
They never replay an imported request.
