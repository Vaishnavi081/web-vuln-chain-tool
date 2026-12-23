# Discovery Engine v2 Evaluation Protocol

## Frozen evaluation inputs

Before implementing the extractor, the development and holdout HAR fixtures and their separately stored ground-truth labels were committed in `6df54c9`. The holdout was opened during an implementation smoke run. This report is therefore exploratory, and it should not be presented as a blind generalization result. Matching criteria were not changed after that smoke run. A future independent result needs a new holdout set. Ground truth identifies expected response-to-request value recurrences, inferred resource-reference links, and maximum composed workflow length.

The six controlled HAR traces use synthetic values. They do not contact applications. The development cases cover a response value reused in a later path and a response value reused in a later JSON request body. Holdout cases cover a three-operation workflow, a partial workflow, coincidental field names with different values, and a nonmatching resource identifier.

Run the offline evaluation from the repository root with:

```sh
./.venv/bin/python -m benchmarking.discovery_engine_v2_eval
```

## Evidence interpretation

A matching value in an earlier JSON response and a later request establishes an observed value recurrence. A recurrence in a request path can support an **inferred resource reference**. A recurrence in a JSON request body supports a **producer-consumer dependency**. Neither label proves that the application treats the value as a resource identifier, and neither establishes a security flaw.

The extractor must keep matched values out of its output and retain only opaque references, finding IDs, and structural locations such as a JSON pointer or path-segment index. Nonmatching values remain unknown. They do not create a different-resource claim.

## Evaluation measures

The primary measure is exact recovery of expected producer-consumer edges by finding ID and correlation kind. Workflow composition is measured by the longest directed path of operations. Resource-reference inference is counted only for response-to-path edges. Candidate-family output is reported separately and is not required for a generic workflow dependency.

The initial run recovered both development edges and all three labelled holdout edges. Holdout precision and recall are both 1.00 across only three expected edges. The holdout composed a three-operation path from two inferred edges. It also preserved the partial two-operation prefix and left coincidental or nonmatching values unlinked. These are counts from small synthetic traces. They are not deployed-application estimates.

Response-to-path reuse produced an `inferred` resource relationship. JSON-body reuse produced a producer-consumer edge without a resource claim. No security candidate was generated for these generic workflow edges, and no new candidate family was added.

The extractor compares values in memory. Reports and returned evidence contain no matched raw values. Opaque `R-auto-` references are assigned by the extractor within each HAR. The inference records the producer and consumer finding IDs and their JSON-pointer or path-segment locations.
