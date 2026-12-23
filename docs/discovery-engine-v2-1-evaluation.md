# Discovery Engine v2.1 Correlation Reliability Protocol

## Frozen cases

The development and holdout HAR traces and their separate ground-truth labels are prepared before v2.1 changes. Development cases cover a unique response-to-path recurrence and a unique response-to-JSON-body recurrence. Holdout cases cover repeated values across workflows and sessions, retry duplication, temporal overlap, conflicting HAR order without timestamps, timestamp-supported reordered entries, default-port and trailing-dot origin equivalence, innocuous field names carrying a matched value, and nonmatching values.

The traces contain synthetic values and make no network requests. Holdout labels specify correlation status and dependency candidates separately. A value recurrence can be ambiguous without producing a workflow edge.

## Required semantics

- `value_correlation_id` identifies exact-value recurrence within one HAR artifact. It does not identify a resource.
- A unique response-to-request recurrence is a dependency candidate only when the producer response completed before the consumer request began.
- Entry order alone is recorded as capture order. Missing or contradictory temporal evidence does not create a dependency candidate.
- Multiple plausible producers or consumers preserve an ambiguous correlation and produce no asserted workflow edge.
- Path reuse can be labelled a resource-reference candidate. `resource_identity` remains unestablished.
- Nonmatching values remain unknown and do not create a different-resource claim.
- Matched values must be absent from returned evidence and reports.
- Route templating changes only a path segment participating in a value correlation. Existing privacy redaction remains separate.
- Default ports and trailing-dot hostnames normalize for origin comparison. The observed origin is retained separately without user information.

## Measures

Score dependency candidates by exact producer and consumer finding IDs plus correlation kind. Report correlation statuses, ambiguity counts, capture-order status, composed workflow lengths, and privacy checks separately. Do not present these results as security-vulnerability accuracy.
