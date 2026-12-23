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
- Correlation IDs derive from participant finding IDs, structural locations, roles, and correlation kind. They do not use the matched value and do not depend on the ordering of other correlations.

## Correlation status meanings

| Status | Meaning | Dependency candidate |
| --- | --- | --- |
| `unique_temporal_recurrence` | One producer event and one consumer event, with response completion before request start | Yes |
| `timestamp_supported_array_order_conflict` | Reliable timestamps support the dependency even though HAR array order is reversed | Yes, with the conflict retained |
| `ambiguous_multiple_producers` | More than one response event could have produced the reused value | No |
| `ambiguous_multiple_consumers` | More than one request event reused the value | No |
| `ambiguous_multiple_producers_and_consumers` | Multiple events occur on both sides | No |
| `temporal_overlap` | The consumer request began before the producer response completed | No |
| `capture_order_only` | HAR array order is forward, but timing is unavailable | No |
| `entry_order_conflict` | Array order or timestamps contradict a producer-before-consumer sequence | No |
| `timestamp_completion_unknown` | Both request starts are known, but producer response completion is unavailable | No |
| `ambiguous_occurrence_limit` | The bounded occurrence cap was exceeded | No |

Correlations list their participant finding, observation, operation, entry index, structural location, and role. Dependency candidates cite a correlation and keep `resource_identity_status` set to `not_established`. Matched path values are replaced in returned route evidence, including the observed route field, while nonparticipating path segments remain unchanged except for the importer's independent privacy redactions.

## Timestamp trust boundary

`startedDateTime` is treated as the capture tool's recorded request start. HAR `time` is treated as the elapsed request duration, so response completion is estimated as `startedDateTime + time`. A dependency candidate's `timing_source` is `har_startedDateTime_plus_time`. HAR array order is not causal evidence.

The extractor can reject missing completion times, malformed times, reversed start times, and request/response overlap. It cannot authenticate the capture tool's clock, verify that `time` was measured consistently, or determine whether multiple captures share a clock. A timestamp-supported array-order conflict is therefore conditional on the originating capture tool having trustworthy timestamps. Capture-level timing quality remains an explicit unverified assumption.

## Measures

Score dependency candidates by exact producer and consumer finding IDs plus correlation kind. Report correlation statuses, ambiguity counts, capture-order status, composed workflow lengths, and privacy checks separately. Do not present these results as security-vulnerability accuracy.

The evaluation uses two development cases and nine holdout cases. Its synthetic precision and recall summarize only these frozen traces. They do not estimate behavior on deployed applications or establish whether any dependency is security-relevant.
