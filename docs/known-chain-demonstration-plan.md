# Known-chain demonstration plan

## Status

This is a plan, not a completed experiment. No TarantuBench lab has been
downloaded or run in this repository, and no candidate path is claimed from an
external benchmark. The public benchmark documentation confirms the dataset
schema and chain families, but this workspace currently has no local dataset
row or `server_code` source to annotate. No annotation has been fabricated.

## Target fixture

Use one TarantuBench v1 lab whose dataset row has a non-null `chain_type` and a
documented two-step chain. The benchmark repository describes 34 multi-step
labs and exposes the `chain_type` field in its dataset schema. A first candidate
is `corporate-portal-chain-xss-idor`, subject to verifying the exact dataset row
and version before use.

## Inputs and annotation

Keep the target application and exploit execution out of this evaluation. Use
static, saved scanner exports and the dataset's published ground-truth chain
label. For 5–10 findings from one lab, a human annotator will record an
annotation file with this shape:

```json
{
  "finding_id": "F-001",
  "capabilities": [{"object_type": "session", "identity": "user"}],
  "preconditions": [{"object_type": "account", "requires": "authenticated"}],
  "annotation_status": "human_review_required"
}
```

The first annotation pass will use one object type, `session`, and will keep
`identity` explicit. The complete current matcher contract and class guidance
are in [capability-vocabulary.md](capability-vocabulary.md). A
capability/precondition edge is eligible only when a producer capability and
consumer precondition match on the exact object type, identity and name.
Same-host or same-class overlap remains a `co_occurs` or `hypothesis` edge and
cannot substitute for a value-transfer match. Define the terminal goal
capability before annotating; the current traversal still filters terminal goals
by finding class, so a future capability-based goal check is needed for a strict
end-to-end result.

## Run and comparison

1. Save the scanner exports and the human-reviewed annotations under a new
   fixture directory.
2. Build the normalized graph with `exploit-chain chain build`.
3. Propose paths with `exploit-chain chain propose`.
4. Compare each proposed path with the dataset `chain_type` and record the
   exact finding classes, capability/precondition pairs, direction, edge types,
   `candidate` status, and `verification_required` values.

The result is a case study only. A matching path is still a candidate with
hypothesis edges; it is not a verified exploit chain. A zero or mismatching path
is recorded as a limitation of the annotations or current graph rules.

## Acceptance record

The eventual result must state the lab identifier and dataset version, the
ground-truth chain, the candidate path, whether the direction matched, and why
each edge remains unverified. No success claim will be made until those fields
and the static input hashes are saved.

## Current blocker

The next concrete input is a locally saved, versioned TarantuBench row (or
another documented chain fixture) containing the ground-truth chain and source
material. Until that input is supplied or intentionally acquired, the existing
fixtures are exhausted: the corrected local fixture and corrected real scan are
negative controls, and the capability layer has no reviewed annotations to
traverse.
