# Authorization-Boundary Evaluation v1

## Objective

This evaluation tests whether passive HAR evidence can distinguish resource
identity and observed access outcomes across four contexts in an independently
designed resource-sharing application. It does not change the passive analyzer,
profile binding, or validation allowlist.

## Fixture and ground truth

`fixtures/phase12/resource_share_acl.py` implements a document-level sharing
policy. The creator and one explicitly shared account can read a document. A
different authenticated account receives `403`, and a request without a
session receives `401`. This is a per-resource ACL design, separate from the
workspace-membership fixture.

The four expected outcomes were recorded in
[`data/authorization_boundary_eval_v1/ground-truth.json`](../data/authorization_boundary_eval_v1/ground-truth.json)
before the fixture run. The evaluator never supplies those labels to the HAR
normalizer or candidate analyzer. No application profile is loaded. Each
scenario receives a capture of the same actual document creation and one
context-specific read. The evaluation sends eleven bounded loopback requests.

## Result

The preserved run is
[`data/authorization_boundary_eval_v1/results.json`](../data/authorization_boundary_eval_v1/results.json).

| Context | Expected and observed status | Resource identity | Candidate or policy result |
| --- | ---: | --- | --- |
| Creating principal | `200` | Inferred | No cross-principal candidate |
| Explicitly shared principal | `200` | Inferred | Incomplete cross-principal candidate |
| Unshared authenticated principal | `403` | Unknown | Value-flow candidate, policy unresolved |
| Unauthenticated request | `401` | Unknown | Context-unresolved candidate |

The application outcomes matched all four predeclared expected statuses. The
resource identity inference appeared for the creator and shared account,
whose successful responses repeated the document identifier. The denied
responses did not repeat it, so those cases remained value-flow evidence.

The candidate analyzer made **zero authorization-policy conclusions**. It did
not establish that the shared account's `200` was permitted by an independent
policy source, or that the unshared account's `403` represented the intended
boundary. It retained the authorization boundary as unresolved, and every
candidate remained validation-ineligible. The analyzer recognized interaction
and response differences while leaving entitlement reasoning open.

## Interpretation

This is not a successful authorization-boundary inference result. It is a
controlled boundary evaluation showing that the current product can observe
principal contexts, repeated resource references, and different HTTP outcomes
without deciding who is entitled to access the object. The run therefore
locates the next evidence gap at explicit sharing or membership relationships,
not at resource identity.

The ground-truth policy is fixture knowledge used only to score the experiment.
It is not present in the candidate analysis input. A future policy inference
would need independently supported evidence of the grant relationship and
would have to keep inferred entitlement separate from a confirmed violation.

## Reproduction and privacy

Run the evaluation into a new output path because the runner creates reports
with exclusive file creation.

```sh
python -m benchmarking.authorization_boundary_eval_v1 \
  --output /tmp/authorization-boundary-results.json
```

The raw HAR files are temporary and removed after analysis. The saved result
contains statuses, opaque assessment labels, reason codes, prerequisite codes,
source hashes, and request counts. It omits the loopback origin, credential
values, account identifiers, and document identifier. No model provider or
RAG service is used.

Focused regression test:

```sh
python -m pytest -q tests/test_authorization_boundary_eval.py
```
