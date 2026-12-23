# Discovery Engine v2 Evaluation Protocol

## Frozen evaluation inputs

Before implementing the extractor, the development and holdout HAR fixtures and their separately stored ground-truth labels were prepared. The holdout files are reserved for the first evaluation run. Ground truth identifies expected response-to-request value recurrences, inferred resource-reference links, and maximum composed workflow length.

The six controlled HAR traces use synthetic values. They do not contact applications. The development cases cover a response value reused in a later path and a response value reused in a later JSON request body. Holdout cases cover a three-operation workflow, a partial workflow, coincidental field names with different values, and a nonmatching resource identifier.

## Evidence interpretation

A matching value in an earlier JSON response and a later request establishes an observed value recurrence. A recurrence in a request path can support an **inferred resource reference**. A recurrence in a JSON request body supports a **producer-consumer dependency**. Neither label proves that the application treats the value as a resource identifier, and neither establishes a security flaw.

The extractor must keep matched values out of its output and retain only opaque references, finding IDs, and structural locations such as a JSON pointer or path-segment index. Nonmatching values remain unknown. They do not create a different-resource claim.

## Evaluation measures

The primary measure is exact recovery of expected producer-consumer edges by finding ID and correlation kind. Workflow composition is measured by the longest directed path of operations. Resource-reference inference is counted only for response-to-path edges. Candidate-family output is reported separately and is not required for a generic workflow dependency.

The holdout is opened after the extractor is frozen against the development cases. Any later changes that use holdout results require a new holdout version for independent evaluation.
