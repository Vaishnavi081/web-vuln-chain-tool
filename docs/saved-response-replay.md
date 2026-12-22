# Saved HTTP response capture and replay

`validation.saved_response` defines a bounded response record and response
source for the existing hypothesis validator. The validator uses a live
scope-controlled source by default. Supplying `SavedResponseSource` routes
each approved recipe step through the saved source; it never falls through to
live HTTP.

## Record contract

Each frozen `SavedResponse` contains:

- `candidate_id` and `step_id`, which bind the response to one proposal step
- the HTTP `status`
- only header values referenced by the step's expectation, confirmation, or
  header extraction
- `json_subset`, projected from the step's JSON assertions and extraction
  paths; an asserted array keeps only fields named by its matcher
- timezone-aware `captured_at` and a `source` of `live:<run_id>` or
  `fixture:<name>`
- `body_bytes_sha256`, which records body provenance without storing the body

Capture is opt-in through `SavedResponseRecorder`. The validator records a
response only after the candidate is Tier A, automatic preflight has approved
it, and the per-step callback returns the existing `auto_approve` decision.
The recorder does not store the full response body. Referenced values can still
be sensitive, so response records belong in private local storage.

## Use the validator with a saved source

```python
recorder = SavedResponseRecorder(candidate_id, source=f"live:{run_id}")
validate_hypothesis(
    hypothesis,
    target_origin,
    scope=scope,
    approve_step=approve_tier_a_step,
    saved_response_recorder=recorder,
)

saved_rows = [item.to_dict() for item in recorder.records]
source = SavedResponseSource(candidate_id, saved_rows)
replayed = candidate_to_hypothesis(candidate)
validate_hypothesis(
    replayed,
    target_origin,
    scope=scope,
    approve_step=approve_tier_a_step,
    response_source=source,
)
```

The same validator assertion path evaluates live and saved responses. A
missing, duplicate, mismatched, or incomplete response raises
`ReplayMiss(candidate_id, step_id)`. The exception does not trigger live
fallback. Saved replay rejects multipart and concurrent executor actions
before sending any request.

The first projection supports status checks, referenced response headers,
JSON path checks, equality/inequality checks, array membership projections,
and JSON extraction. Body text assertions, regex/cookie extraction, and paths
whose names indicate credentials or personal data are not captured; replay of
such a step fails closed with `ReplayMiss`. The test suite includes a Tier A
capture and replay whose outcome is identical and whose replay adds zero live
transport calls.
