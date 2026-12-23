# Profile-free transfer robustness evaluation v1

## Evaluation setup

This six-case set tests whether query-value correlation separates a useful
resource relationship from unrelated or non-resource value reuse. Labels were
saved in
[robustness-ground-truth.json](../data/profile_free_transfer_v1/robustness-ground-truth.json)
before the HAR cases were prepared. The runner wrote every profile-free
discovery snapshot before it opened the labels for scoring.

The implementation under evaluation was frozen. Its fingerprint is recorded
in
[the freeze manifest](../data/profile_free_transfer_v1/robustness/runs/robustness-01/freeze-manifest.json).
The evaluation used no profile, model call, or validation request. Inputs are
synthetic HAR captures with two explicit authenticated subjects. The cases
vary the relationship semantics while keeping the observed value-transfer
patterns clear.

## Results

| Case | Expected IDOR relationship | Candidate output | Result |
| --- | --- | --- | --- |
| Genuine query resource transfer | Yes | One incomplete candidate | Matched |
| Coincidental value in unrelated operations | No | One incomplete candidate | False positive |
| Echoed workflow nonce with no resource identity | No | One incomplete candidate | False positive |
| Sensitive access-token query parameter | No | No candidate | Abstained |
| Consumer query value differs from producer response | No | No candidate | Abstained |
| Two competing producers for one consumer | No | No candidate | Abstained as ambiguous |

Across six cases, the analyzer emitted three candidates. One matched the
single positive label, and two were false positives for the resource
relationship label. The three negative cases with no candidate were correct
nonproposals. There were no missed positive labels.

| Metric | Result |
| --- | ---: |
| Labeled positive relationships | 1 |
| Matched candidates | 1 |
| False-positive candidates | 2 |
| Missed positive relationships | 0 |
| Abstained cases | 3 |
| Precision on this set | 1/3 |
| Recall on this set | 1/1 |

The precision and recall values describe this small set. They do not estimate
general application performance.

## What the cases show

The genuine transfer produced one response-to-query link from
POST /v7/cargo/submit to GET /v7/cargo/lookup. Distinct opaque principal
references were attached to the two operations. The candidate remained
incomplete and validation-ineligible.

The unrelated telemetry value and the echoed workflow nonce both produced the
same candidate family. In these cases, value recurrence and distinct
principal contexts were present, while resource identity was absent. The
analyzer's output remained incomplete and listed resource and authorization
questions for follow-up. This is evidence that the current relationship
candidate rule treats exact value transfer as a useful IDOR lead even when the
value has another application role.

The sensitive query case produced zero query-reference occurrences because
the parameter name contained an access-token marker. The missing-value case
had a query value, but it did not recur in an earlier response. The competing
producer case reported ambiguous_multiple_producers and emitted no candidate.

## Evidence lineage and artifacts

Each saved case result includes the HAR digest, frozen discovery digest,
candidate signature, reason codes, observation IDs, interaction-link IDs,
producer and consumer locations, correlation diagnostics, and validation
eligibility. The complete assessment and snapshots are in
[robustness-01](../data/profile_free_transfer_v1/robustness/runs/robustness-01/).
The input HAR files are in
[the cases directory](../data/profile_free_transfer_v1/robustness/cases/).

Re-run the evaluation with the current code and write to a fresh directory:

    .venv/bin/python benchmarking/profile_free_transfer_robustness_eval_v1.py \
      --output-dir data/profile_free_transfer_v1/robustness/runs/robustness-repeat

## Engineering interpretation

Query extraction and echo handling worked on the intended positive case and
preserved abstentions for sensitive, missing, and ambiguous evidence. The
largest measured error in this set is candidate semantics. Exact value flow
can describe telemetry correlation or a workflow nonce, and the current
candidate layer can place either under its multi-session object-read family.
The evidence remains labeled as value flow, and the candidate is ineligible
for validation. Keep these cases as frozen controls while the next work
examines how the product acquires useful workflow interactions. The acquisition
boundary and its first implementation decision are recorded in
[Workflow evidence acquisition boundary v1](autonomous-workflow-acquisition-boundary-v1.md).
