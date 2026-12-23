# Discovery Engine v2.2 Synthetic Passive Workflow Evaluation

## Dataset scope

This suite contains four development and sixteen holdout HAR traces. The traces are generated synthetic examples. The repository contains no independently collected, authorized browser HAR captures for this evaluation. The suite therefore stress-tests workflow composition and extraction coverage, but cannot establish generalization to deployed applications.

Labels were prepared with the traces before the v2.2 evaluator and report were added. No network requests are issued.

During the first development run, the `nested_json_chain_with_background` development fixture was found to omit the producer value required by its already-frozen label. The development HAR response was corrected to match that label. No holdout HAR file or label was changed.

## Evaluation dimensions

The suite covers longer captures with background traffic, multi-operation workflows, nested JSON, multiple users and resources, pagination cursors, retries, repeated polling, branching workflows, UUID and numeric identifier forms, and JSON, text, XML, and URL-encoded content.

Dependency candidates are scored by exact producer and consumer finding IDs plus correlation kind. Correlation statuses, workflow lengths, provenance, and raw-value privacy are reported separately. Identifier format eligibility is measured separately from input-location coverage. A format recognized by the current heuristic can still be missed when its value appears only in a query, form body, XML response, or plain-text response.

## Identifier format interpretation

`expected_syntax` records whether the current v2.1 reference-value filter is expected to accept that format. It does not assert that the identifier is semantically meaningful. Runtime outcomes distinguish unique temporal recurrence, ambiguous recurrence, and no observed correlation. The evaluator does not modify or broaden the heuristic.

## Timing limitation

Positive dependencies use HAR `startedDateTime` and `time` under the trust boundary documented in the v2.1 protocol. Capture-tool clock quality is not independently verified. Results remain conditional on valid capture timing.

## Reporting

The report is an exploratory result on synthetic cases. It must not be described as independently collected application performance, vulnerability accuracy, or proof that a workflow is security-relevant.

## v2.2 result and observed coverage gap

The development split recovered 3 of 3 labelled dependencies with no false positives. The synthetic holdout recovered 8 of 9 labelled dependencies with no false positives. Fourteen of fifteen holdout correlation-status and workflow-length labels matched. The single missed edge is the five-digit numeric handoff from a JSON integer response to a URL path.

The format probes found an input-type inconsistency. A five-digit JSON integer is accepted by the integer branch of the current filter, while the same five digits as a string fail the six-character string pattern. The holdout path therefore remains uncorrelated. This result is recorded without broadening the matcher.

The traces also confirm current extraction gaps for values carried only in query parameters, URL-encoded bodies, XML responses, and plain-text responses. These are coverage findings, separate from candidate precision and ambiguity handling.

The syntax probes are a separate frozen inventory in `data/discovery_engine_v2_2/identifier_format_probes.json`. They measure acceptance by the existing value-shape filter without adding accepted formats. Their expected classifications include five-digit numeric strings so the evaluation can check consistency with the filter's five-digit numeric-integer behavior. Trace-level outcomes separately show when an accepted shape is ambiguous or occurs in a location the extractor does not inspect.
