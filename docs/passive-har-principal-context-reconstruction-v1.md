# Passive HAR Principal-Context Reconstruction v1

## Objective

This change adds a deterministic, profile-independent baseline for linking authenticated requests in an ordinary HAR file to principal identities explicitly named by successful authentication responses. The reconstruction runs during normal `--har` analysis and feeds the existing operation inventory and candidate API. A successful unambiguous authentication response can also be retained as principal evidence when its session has no later matching request in the capture. Such a record has no authenticated request IDs and does not assign that principal to another operation.

Principal context is still evidence about identity association. It does not establish resource identity, authorization policy, or a security defect.

## Binding rule

The extractor creates a session binding only when one successful 2xx JSON response contains exactly one recognized session credential and one explicit identity key in a `session` or `authentication` object.

Recognized session credential fields are `token`, `access_token`, and `session_token`. Recognized identity fields are `key` or `id` under `subject`, `principal`, `user`, or `account`.

A later request is associated with that session only when its `Authorization` header uses `Bearer`, `Session`, or `Token` and the credential exactly matches the successful response's credential. Token values are used only as in-memory join keys. Opaque references use a per-analysis HMAC salt, so raw tokens and identity values are not placed in the report.

Different sessions with the same explicit subject receive the same principal reference and different session references. A token associated with conflicting subjects is ambiguous and leaves the request unresolved. Failed authentication responses, unmatched credentials, duplicate authorization headers, unsupported authorization schemes, and cookie-only context do not produce principal assignments.

## Provenance in the ordinary CLI report

The `passive_har_candidate_discovery` section now uses schema version 2. Each observation can include opaque principal and session references. `principal_context_evidence` records:

- The successful authentication response finding and status.
- The JSON locations used for the subject and session credential.
- The later request findings associated with that session, if any.

The report contains no credential or subject values. References are randomized for each HAR analysis and should only be compared within that analysis. Separate HAR files are not implicitly joined. An unused session's subject reference is supported by the successful response only. It does not prove that the session was accepted by a later request.

## Evaluation evidence

The focused tests cover a successful login-to-request binding, different session tokens for one subject, conflicting identities for a reused token, failed authentication, and cookie-only requests. A loopback run against the tenant-membership fixture also exercises two registered users, successful login responses, a vulnerable `200` read, and a membership-enforcing `403` control.

The ordinary CLI integration test supplies a HAR with two successful session
responses and the corresponding authenticated create and read requests. It
reports two distinct principal contexts. When the read response repeats the
same resource-shaped value at the matching JSON location, the separate
multi-signal resource inference described in
[passive-har-resource-identity-inference-v1.md](passive-har-resource-identity-inference-v1.md)
produces an incomplete `INFERRED_CROSS_PRINCIPAL_RESOURCE_RELATIONSHIP`
candidate. The candidate remains validation-ineligible, and the CLI dispatches
no validator request from this passive path.

The secure-control fixture also produces an incomplete cross-principal value-flow candidate. This confirms that principal reconstruction identifies different authenticated subjects while leaving authorization-policy evaluation unresolved.

Run the focused suite with

```sh
./.venv/bin/python -m pytest -q tests/test_principal_context.py tests/test_passive_dependencies.py tests/test_cli_passive_har_report.py
```

## Limits

The supported input is intentionally narrow. Cookie and `Set-Cookie` session association, OAuth response shapes outside the recognized containers and fields, Basic authentication, non-JSON login responses, and subject identifiers outside the supported paths remain unresolved. A matched login response associates a credential with an explicit subject. It does not prove that the application continued to accept that session on every later request. The current implementation does not verify the capture's origin authenticity or distinguish an application-generated subject from an attacker-controlled response body. HAR evidence should be interpreted within the application's authorized capture and provenance boundary.

Automatic principal-context reconstruction does not make the candidate a
verified IDOR. Any inferred resource identity remains unconfirmed, and
authorization-boundary evidence remains unresolved. No candidate produced by
this passive path is eligible for deterministic validation.
