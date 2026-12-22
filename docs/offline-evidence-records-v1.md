# Offline evidence records v1

This first slice provides a passive view of endpoint metadata already present in
normalized findings. It does not change live scanning, contract evaluation, or
validation.

## Records

`EvidenceObservation` records one source's method, route representation, field
names, media types, response status, source, observation mode, verification
state, and evidence kinds. The finding adapter ignores URL queries, body
values, headers, and cookies. It retains an opaque finding reference when one
is available. Principal and session references remain unknown unless a caller
supplies explicit opaque `P-` and `S-` references. These references identify
different concepts and never imply one another.

The record keeps a privacy-reduced `observed_route` and a separate
`route_template` used for grouping. When no template is supplied, the template
is derived from the observed path by replacing long opaque segments and
numeric segments of at least five digits. A supplied template is accepted
only when its syntax is valid and its literal segments match the observed
path. It receives the same privacy reduction. Invalid or unrelated templates
leave the observation unresolved with a `route_template_issue`. The source
finding remains the reference for the original route. Percent-encoded path
segments and repeated slashes are not decoded or rewritten. Derived dot
segments remain as observed, while supplied templates with dot segments are
marked invalid.

`ApplicationOperation` groups observations by canonical origin, route template,
and method. Default HTTP and HTTPS ports, case, trailing hostname dots, IDNs,
and IPv6 text are normalized. Hostname internationalization uses Python's
built-in `idna` codec, which is not a claim of equivalence across every IDNA
processing standard. Each `FieldSupport` retains the IDs of the
observations that supplied a field. Each `ObservationContext` associates one
observation ID with its optional principal and session references. An unknown
method stays unresolved instead of being assigned to a method-specific
operation.

`P-` identifies a caller-defined principal context, not a verified human
identity. `S-` identifies a caller-defined session context, not proof of
authentication. Missing references never imply shared identity or session.
Repeated references mean that the caller intentionally associated those
observations. Both observation and context records reject malformed references.

`OperationInventory` contains the observations, grouped operations, and IDs of
observations that could not be grouped.

## Provenance

The source, observation mode, verification state, and evidence kinds have
separate meanings. A scanner finding is `scanner_output` and `reported`.
OpenAPI is `imported_documentation` and `documented`. HAR or validator data is
`recorded_transaction` and `recorded`. Other sources remain `unknown`. No
source label alone claims independent verification. Operation records point to
observation IDs, where the provenance remains available.

Adapter-generated observation IDs are stable for identical sanitized metadata
and source references. A richer version of a finding receives a new ID.
Identical findings without distinct source references can share an ID, so a
persistent evidence store needs stable source references. A caller that creates
a distinct context observation must assign a distinct ID. The inventory
rejects conflicting records that reuse one ID.

## Current limits

The route representation can still contain a sensitive short identifier, so
this record is not a substitute for report redaction. Request fields currently
retain names without a location such as query, path, or body. Unknown locations
remain unknown. The inventory does not interpret ownership, authentication
success, or security impact. Contract diagnostics and candidate
reconsideration do not consume this inventory yet.

The offline tests cover method separation, richer metadata from a second
source, field-level evidence IDs, distinct session references, unknown methods,
origin normalization, route representation, ID stability, and invalid context
references. The contract tests also cover explicit empty selection and `None`
default selection.
