# Passive HAR capture robustness evaluation v1

**Run date:** 2026-12-23  
**Status:** paired single-fixture variations plus one second-fixture workflow  
**Candidate and dependency logic:** unchanged

This report and its v1 result artifact preserve the original timestamp labels. In particular, the rounded millisecond boundary was previously labelled `temporal_overlap`. The precision-aware follow-up reclassifies that boundary as `temporal_order_indeterminate` while retaining clear overlaps as `temporal_overlap`. See [the timing and principal-context follow-up](passive-har-timing-and-principal-context-v1.md) and the v2 result artifact.

## Objective and method

This experiment varies the representation of one captured workflow while keeping the passive normalizer and candidate API fixed. The workflow was captured from the existing loopback-only positive-chain fixture. One principal registered and logged in, created an object, and read that object. The real responses were 201, 200, 201, and 200. The capture contained one principal context in the application, while the HAR importer did not provide a verified principal reference.

The evaluator writes short-lived HAR files under a temporary directory and stores only metrics in the result artifact. It does not invoke a scanner, load a profile, dispatch validation, or retain request values. All fixture traffic is sent directly to `127.0.0.1`. It also captures a second workflow from the separate export-ticket fixture to check the same passive path on a different operation and value shape.

Run it from the repository root with

```sh
./.venv/bin/python benchmarking/evaluate_passive_har_capture_variants_v1.py \
  --output data/passive_har_capture_robustness_v1/results.json
```

## Results

| Capture representation | Correlation result | Passive candidate | Interpretation |
| --- | --- | --- | --- |
| Captured protected GET body retained | `ambiguous_multiple_producers` | 1 incomplete candidate | The repeated object ID prevents a typed dependency. Field-name evidence still proposes an `OBJECT_AND_OWNER_EVIDENCE` candidate. Resource relationship and principal context remain unknown. |
| Protected GET body omitted | `unique_temporal_recurrence` | 1 incomplete candidate | A typed response-to-path link is produced. The candidate reason is `OBSERVED_VALUE_FLOW_CONTEXT_UNRESOLVED`. |
| Authorization headers removed from the HAR | `unique_temporal_recurrence` | 1 incomplete candidate | Same value-flow result. Principal context remains unavailable with or without the header records. |
| Second read occurrence added | `ambiguous_multiple_consumers` | 0 candidates | The identifier has multiple consumers, so no directed dependency is emitted. |
| 1.1 ms producer-to-consumer gap with microsecond timestamps | `unique_temporal_recurrence` | 1 incomplete candidate | The producer response ends before the consumer starts. |
| Same timeline rounded to milliseconds | `temporal_overlap` | 0 candidates | Rounding makes producer completion equal consumer start. The temporal rule requires strict non-overlap. |
| 0.5 ms start gap with 1 ms response duration | `temporal_overlap` | 0 candidates | The recorded request lifetimes overlap. |
| 50 ms start gap with 1 ms response duration | `unique_temporal_recurrence` | 1 incomplete candidate | The recorded order is temporally supported. |

The metrics-only result is saved at [`data/passive_har_capture_robustness_v1/results.json`](../data/passive_har_capture_robustness_v1/results.json). It contains detailed participant locations, correlation statuses, and timestamps for each variant. Every proposed candidate remains incomplete, validation-ineligible, and undispatched. No variant establishes resource identity, distinct authenticated principals, authorization boundaries, or a security effect. The metrics artifact confirms that none of the captured handle, password, label, or export-ticket values were written to it.

The independent export-ticket fixture produced one unique response-to-path dependency and one incomplete candidate with the same unresolved-principal reason. It also produced no resource identity evidence and dispatched no validation. This is evidence that the passive path accepts a second fixture workflow with different routes and field shape. It is not evidence of authorization semantics or broad application generalization.

## Interpretation

The protected response body changes the evidence path, while candidate count alone hides that change. With the body retained, repeated response occurrences make the value correlation ambiguous, but field-name heuristics still create an incomplete candidate. With the body omitted, the same object ID appears once in a response and later in a request path, producing a typed value-flow candidate. Neither outcome proves an IDOR.

Timestamp representation matters at the tested boundary. Under the v1 rule, rounding a 1.1 ms gap to milliseconds made the consumer start equal the producer completion and labelled it `temporal_overlap`. The precision-aware v2 rule identifies that equality as indeterminate. A second consumer correctly makes the link ambiguous.

Authorization headers without matching successful session-and-subject evidence did not provide principal evidence in either v1 header variant. The current deterministic binding rules are documented in [Passive HAR Principal-Context Reconstruction v1](passive-har-principal-context-reconstruction-v1.md).

## Limits

This is one controlled workflow on one fixture. Several time-spacing cases use simulated timestamps applied to the same captured events. The results characterize the current extractor's behavior at those exact inputs and do not estimate real-world frequencies. The captured principal was the same for creation and reading. Candidate output is advisory and was not validated.

An earlier integration note compared captures from different fixture setups and treated the body difference as a direct cause. That comparison was not controlled. The paired results here supersede that claim. On the same fixture, the body-retained and body-omitted captures both produce one candidate through different evidence paths.
