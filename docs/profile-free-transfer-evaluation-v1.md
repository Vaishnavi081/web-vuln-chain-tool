# Profile-free query transfer evaluation v1

## Question and boundary

This experiment asks whether ordinary passive HAR analysis can construct a
useful create-to-read relationship candidate when an unfamiliar application
passes its resource reference in a query parameter. The app uses opaque route
and field names. The analyzer received one raw HAR and its target origin. It
received no profile, expected chain, relationship label, or application
semantics. Ground truth was stored before the capture and applied only after
the frozen discovery output was written.

The local app and interaction harness are independent of the existing Phase 12
fixtures. The harness registered two synthetic principals, authenticated both,
created a parcel as one principal, and read it as the other. It captured six
requests and responses into a HAR. The sequence is predeclared by the
experiment harness, so this evaluates normalization and relationship
construction from captured interactions. It does not show that the product
autonomously discovers and executes an unfamiliar workflow from a target URL.

No model call, profile load, validation contract, or post-discovery request was
used. The raw HAR contains synthetic local credentials and tokens. The
normalized result keeps only opaque references and field locations.

## Frozen baseline

The raw capture, ground truth, discovery snapshot, assessment, and source
fingerprint are preserved under
[data/profile_free_transfer_v1/runs/transfer-01b/](../data/profile_free_transfer_v1/runs/transfer-01b/).
The baseline was produced before changing passive value-flow extraction.

| Stage | Baseline result |
| --- | --- |
| Requests acquired | 6 of 6 |
| Expected operations normalized | 4 of 4 |
| Principal contexts recovered | 2 |
| Cross-principal read response | 200 |
| Query-reference occurrences extracted | 0 |
| Interaction links and candidates | 0 |
| Earliest failure | Interaction value extraction |
| Validation requests | 0 |

The raw HAR contains manifestRef on the consumer request and manifest.ref
in the producer response. The profile-free normalizer retained the query
parameter name, but did not correlate its value with the earlier response.
The baseline therefore missed the one labelled relationship even though both
operations and distinct principal contexts were present.

## Targeted change and replay

The passive evidence path now extracts bounded query-parameter values from
HAR queryString records, with a URL-query fallback when those records are
absent. Sensitive parameter names are excluded, and values are compared only
through run-local opaque references. Query links retain their request
location. They remain value-flow evidence and do not establish resource
identity.

The capture's read response echoes the reference. The correlation logic keeps
that response visible in the recurrence record while selecting the unique
earlier response as the producer for a query consumer. This exception applies
only when one earlier producer and one response echo occur in the same
consumer event. Multiple producers remain ambiguous.

The same frozen HAR was replayed through the updated analyzer.

| Measure | Frozen baseline | Post-change replay |
| --- | ---: | ---: |
| Expected operations normalized | 4/4 | 4/4 |
| Query-reference occurrences | 0 | 1 |
| Interaction links | 0 | 1 |
| Relationship candidates | 0 | 1 |
| Ground-truth matches | 0/1 | 1/1 |
| False-positive candidates | 0 | 0 |
| Cross-principal relation | Unknown | Distinct opaque references |
| Candidate status | No proposal | Incomplete |
| Validation eligibility | None | Ineligible |
| Validation requests | 0 | 0 |

The candidate roles are POST /v4/parcel-registry and
GET /v4/parcel-inspector. Its reason is
OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW. Resource identity, the authorization
boundary, and security impact remain unresolved. The observed 200 response
does not establish that access violated the application's intended policy.

This is one matched label from one controlled run. The 1.0 precision and
recall describe this sample and are not population estimates.

## Reproduction

Replay the frozen raw HAR without network requests:

    .venv/bin/python benchmarking/profile_free_transfer_eval_v1.py replay \
      --raw-capture data/profile_free_transfer_v1/runs/transfer-01b/raw-capture.har \
      --output /tmp/profile-free-transfer-replay.json

Capture a fresh local run in a new directory:

    .venv/bin/python benchmarking/profile_free_transfer_eval_v1.py capture \
      --output-dir data/profile_free_transfer_v1/runs/transfer-repeat

A fresh capture is evaluated with the current code. The historical frozen
baseline remains the original saved snapshot and is not overwritten.

Focused verification:

    .venv/bin/python -m pytest -q \
      tests/test_passive_dependencies.py \
      tests/test_interaction_links.py \
      tests/test_cli_passive_har_report.py

## Interpretation and remaining boundary

The result locates a concrete discovery weakness at request-value extraction
and shows a targeted improvement on the same evidence. It supports
profile-free construction of an advisory relationship from query-based
interaction evidence. The fixture and workflow are local and controlled.
Scanner-discovered routes, autonomous workflow acquisition, broader
application families, and independent multi-application performance remain
unmeasured.
