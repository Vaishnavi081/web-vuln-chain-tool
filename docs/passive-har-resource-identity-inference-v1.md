# Passive HAR Resource-Identity Inference v1

## Objective

This adds a bounded resource-identity hypothesis to ordinary passive HAR analysis. It uses repeated value evidence, response structure, route shape, operation methods, and timing together. The result is labelled `inferred` and remains distinct from observed or confirmed identity.

The hypothesis supports investigation of a possible relationship. It does not prove that an access-control policy was violated.

## Inference rule

The normalizer emits a resource-identity inference only when all of these conditions hold within one HAR artifact:

1. One `POST` response contains a reference value.
2. A later `GET` request uses the same value in one path segment, and timestamp precision establishes that the create response completed first.
3. The `GET` response contains the same value at the same JSON location as the `POST` response.
4. The response field ends in `key` or `id`.
5. The `POST` route ends in a static collection segment, while the `GET` route ends in an identifier below that same collection segment.
6. Both responses are successful 2xx responses and the evidence resolves to one create observation and one read observation.

The rule combines independent structural and interaction signals. Route names and field paths alone do not create an inference. A value-flow link alone does not create a resource claim.

## Reporting and candidate behavior

The passive result includes `resource_identity_inferences` with the evidence locations, collection segment, opaque resource reference, status `inferred`, and supporting signals. The resource relationship model receives a typed claim with basis `inferred`. Its assessment remains `inferred`, never `observed`.

When principal references are distinct, the candidate API may emit an incomplete `INFERRED_CROSS_PRINCIPAL_RESOURCE_RELATIONSHIP` candidate. It retains `relationship.resource_identity_confirmation`, `relationship.authorization_boundary`, and `effect.authorization_impact` as missing prerequisites. It remains validation-ineligible.

If the read response omits the repeated identity value, the normalizer can preserve the response-to-path value-flow candidate while leaving resource identity unknown. If repeated producers or consumers create additional ambiguity, the inference rule abstains.

## Fixture results

The tenant-membership fixture's vulnerable run returns the owner-created record to a distinct actor with `200`. Its `POST /workspaces/records` and `GET /vault/records/{key}` responses both contain the same value at `record.key`. The read request path contains that value between the two responses. The route shapes share the `records` collection segment. The normalizer therefore reports an inferred relationship. The candidate remains incomplete and ineligible for validation.

The membership-enforcing control returns `403` without the record body. It supplies a response-to-path value flow and distinct principal contexts, while the resource-identity inference remains absent. This difference demonstrates that the current rule depends on the read response's repeated resource-shaped value.

The export-ticket workflow does not produce a resource inference because its download response does not repeat the ticket at a matching resource-key location. The value remains an unresolved workflow correlation.

## Verification and limits

Tests cover the live positive fixture, the `403` control, ordinary CLI report output, and the non-resource export-ticket case. The CLI report exposes the inference status and basis without copying matched values, session tokens, or subject identifiers.

This is a conservative pattern-based inference. It can miss resources with unfamiliar route or response shapes. A matching `record.key` path and collection name can still be misleading application semantics, so the status remains `inferred`. The current candidate layer does not determine whether the reading principal was entitled to access the resource or whether a successful response violated policy.

Run the focused tests with

```sh
./.venv/bin/python -m pytest -q tests/test_passive_dependencies.py tests/test_cli_passive_har_report.py
```
