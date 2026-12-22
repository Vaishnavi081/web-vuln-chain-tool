# Indexed graph construction measurement

The graph builder now indexes identical assets, shared parameters, matching
capabilities, and configured class progressions before constructing edges. It
evaluates the candidate pairs in input order, preserving the graph document
produced by the earlier pairwise builder.

For a local comparison, 290 findings were projected from the saved
`reports/juice-shop-live.json` report into graph finding records. The earlier
pairwise implementation took a median of 50.6 ms over five calls. The indexed
implementation took a median of 3.9 ms over twenty calls in the same workspace
and process environment. The complete graph documents compared equal, with
537 edges in each. This is roughly a 13-fold reduction in graph construction
time for that input. It does not measure the full scan, target request time,
model latency, or discovery accuracy.

The report is a saved development run, not an independent benchmark cohort.
The source report's findings include 246 configuration observations. The
measurement does not establish that the candidate paths are valid exploit
chains. The graph currently yields 2,844 candidate paths on this saved report
under the default class-based objective. This count illustrates the need for
independent labels and more selective relationship evidence. The graph and
planner tests cover custom rules, explicit capability
goals, cross-host exclusion, and candidate-only output.

Generic edge weights now rank paths by the weakest supported hop, with mean
hop strength used to break ties. The CLI saves the top 100 by default and
accepts weight overrides from JSON. On the same saved report, path proposal
and ranking took about 191 ms and returned 100 of 2,844 paths. All 100
returned paths had a weakest-hop score of 0.35. Mean hop strength separated
36 paths at 0.475 and 64 paths at 0.4. The input has no reviewed capability
matches and each returned path includes class-progression evidence. The
ordering is an explainable prior. It does not measure precision or support a
calibrated threshold.

The known Basket IDOR replay is measured separately through the annotation
search, which can require both the owner's basket identifier and the actor's
session at the final read. Its [fixture](../research/chain-recovery/basket-idor-e1-fixture.json)
recovers the full known path at rank 1 with one candidate. This is a
positive-control replay with no negative labels and annotations authored after
the E1 result was known. P@1 is 1/1 for this case, not an estimate of
generalization.

The Forged Review [fixture](../research/chain-recovery/forged-review-f1-fixture.json)
uses five linked steps from the later F1 effect capture. It cites an earlier,
separate reviewer-edited E1 validation for class-level corroboration. Its
known path also ranks first among one returned candidate. The [combined
record](../research/chain-recovery/positive-control-summary.json) reports
known-path recovery at rank 1 for 2/2 post-hoc positive-control cases. Both
replays have a single candidate and score 1.0; they do not test discrimination
against wrong chains or establish a general precision estimate.

The [structural audit](../research/chain-recovery/juice-shop-structural-audit.json)
reconstructed 290 findings, 537 edges, and all 2,844 paths from the saved
Juice Shop report. Its top 100 paths and scores match the saved ranking. It
found zero cross-host or otherwise unsupported graph edges and zero invalid
paths, including in the top 100. This is an exclusion result from graph
construction, not evidence that the ranking score separates valid and invalid
paths. The report contains no reviewed capability-transfer edges and no
explicit scanner false-positive markers, so predicate-mismatch and
false-positive negative sets cannot be derived from these 2,844 paths.

