# Passive HAR CLI Report v2

## Product path

The existing `--har FILE` input now has a second, separate output. In addition
to contributing exact-target-origin route hints to the live pipeline, each
supplied HAR is normalized by `infer_passive_dependencies_from_har` and passed
to `analyze_passive_candidates`. The resulting section is included in the
normal JSON report as `passive_har_candidate_discovery`.

The section contains the source file name and SHA-256, normalized observation
and operation provenance, typed interaction links, candidate role bindings,
trigger evidence, reason codes, unresolved prerequisites, resource-identity
assessment, and validation eligibility. Schema version 2 also contains opaque
principal and session references with their authentication-response evidence
and matched request finding IDs. `resource_identity_inferences` lists qualifying
multi-signal inferences, their observation and JSON/path locations, supporting
signals, and an opaque per-analysis resource reference. Candidate relationship
evidence includes its basis, such as `inferred`. Raw request and response
bodies, token values, subject values, and matched values are not copied into
this section. In exported reports, concrete HAR routes are replaced with their
normalized route templates when available.

`authorization_grant_inferences` records narrow share operations that cite a
created resource, an explicitly observed recipient subject, a read permission,
a successful active-state response, and a later read. Grantor, grantee, resource,
permission, read context, temporal ordering, and revocation observations are
represented with opaque references and provenance. Entitlement remains unknown.
The typed record is advisory and is not added to executable hypotheses. A
successful read by an authenticated principal outside the captured grantee can
produce an incomplete `INFERRED_READ_OUTSIDE_CAPTURED_GRANT` passive candidate.
It retains capture completeness, alternate access paths, documented
entitlement, and policy-violation confirmation as missing prerequisites.
The in-memory route hints
remain unchanged for the live pipeline. The report sanitizer also applies a
normalized HAR route template to matching concrete paths elsewhere in the
report, including request-ledger routes. Redaction depends on usable template
evidence or identifier-shaped segments and cannot identify every possible
secret string. A combined scanner, HAR, and profile run is recorded in
[passive-har-live-cli-integration-v1.md](passive-har-live-cli-integration-v1.md).

Each HAR is analyzed independently. Interactions are not correlated across
separate input files. Candidate analysis does not consume application
profiles, profile route declarations, role maps, or validation effects.

## Validation boundary

HAR-derived candidates remain advisory. They are not added to the executable
hypothesis list. Each candidate records `validation_dispatched: false`, and
the report section records `validation_requests_dispatched: 0` with a boundary
description. The ordinary live pipeline may still validate other hypotheses
that it constructs from its own configured profile and findings. Those are
separate from passive HAR candidates.

An exact response-to-path or response-to-query recurrence supports an
`observed_value_flow` link.
The current normalizer can attach principal context when a successful JSON
authentication response contains one explicitly named session credential and
one subject identity, and a later `Authorization` header matches that
credential. Other formats remain unresolved. Different tokens or headers by
themselves never establish distinct principals. Details and provenance fields
are recorded in
[the principal-context reconstruction note](passive-har-principal-context-reconstruction-v1.md).

Where principal context remains absent, the candidate uses
`OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED`, retains unknown semantic and resource
relationship assessments, and lists principal distinction, resource identity,
authorization boundary, and impact as missing evidence. Where distinct
principal references are supported, authorization boundary and impact remain
unresolved. Resource identity remains unknown unless the separate conservative
multi-signal inference rule described in
[passive-har-resource-identity-inference-v1.md](passive-har-resource-identity-inference-v1.md)
is satisfied. Even then, identity is labelled inferred and confirmation remains
a missing prerequisite.

## Reproduction and tests

Use the existing CLI option. This invokes the normal live pipeline, so its
configured reconnaissance and any separate hypotheses may produce requests.
The passive HAR candidate itself remains outside that validation path.

```sh
python main.py https://authorized.example --har traffic.har --output report.json
```

The `passive_har_candidate_discovery` section appears in the JSON report. The
CLI also prints an aggregate count and says that these candidates are kept
separate from validation.

[`tests/test_cli_passive_har_report.py`](../tests/test_cli_passive_har_report.py)
checks the parser's ordinary `--har` input, `main` report assembly, shared
passive candidate API, JSON report writer, provenance and uncertainty fields,
the zero-dispatch boundary, and replacement of a correlated ticket path in the
normal report.

This is product-path integration for a supplied HAR. It does not make the
existing scanner CLI execute application workflows or independently infer an
authorization contract. Principal assignments remain limited to the
explicit-response and `Authorization` patterns documented above.
