# Finding-driven search: first implementation gate

This gate checks whether a bounded search composes **reviewed finding annotations**. It does not measure automatic annotation quality, live validation, or discovery accuracy on real targets.

## Input contract (version 1)

Each eligible finding has a stable `finding_id`, a target URL, an `evidence_spans` mapping from local evidence IDs to non-empty saved spans, and a `chain_annotation` object:

- `status` is exactly `reviewed`. Other statuses are excluded from search. This is an input marker, not independent proof that a blind reviewer assessed the annotation.
- `evidence_refs` is a non-empty list of IDs that must resolve to non-empty spans in the same finding's `evidence_spans`. Resolution establishes provenance, not the correctness of an interpretation.
- `preconditions` and `capabilities` are lists of predicates. Each predicate has a non-empty `object_type` and optional `identity` and `name`. The three fields are trimmed and case-folded and must match exactly. `identity` is an opaque binding label in version 1; the code does not know whether it denotes a resource, principal, or credential instance. No wildcard or synonym inference occurs.
- An empty precondition list means the annotated component has no prerequisite *within this model*. It does not mean the target is publicly exploitable.
- Missing capabilities, malformed predicates, duplicate finding IDs, or a missing target host make an annotation ineligible. Unknown facts remain unknown.

The goal uses the same predicate shape. Search is restricted to one target host, bounded by depth, state count, and result count. Output is a candidate with its finding path, matched prerequisites, evidence references, and diagnostics. It has no HTTP steps and cannot enter live validation.

## Fixture and comparison

The first synthetic positive fixture has three annotated components that jointly reach the goal. The negative fixture changes the `identity` field of one of the final component's two preconditions from the abstract label `target` to `other`; every other field stays the same. These labels do not represent a documented endpoint or credential instance. The pairwise baseline traverses adjacent links and proposes the three-component path in **both** fixtures: the preceding component satisfies the `bridge` precondition, but the baseline does not check the additional `start` precondition. It can even propose a shorter spurious path on the positive fixture. State search accepts the positive and rejects the negative because `start` for identity `other` was never established. Both methods compose the positive path. This comparison demonstrates checking every prerequisite across the path under exact tuple matching, rather than composition unique to state search or a real-world object-identity check.

These designer-authored fixtures are **engineering checks only**. Their `reviewed` markers are synthetic inputs. They establish neither independent annotation quality nor target discovery. The gate passes when search returns the positive path, rejects the negative, and stays within configured bounds. The pairwise baseline must return the same three-component path on both fixtures. The family proposer is not invoked: these fixtures lack the normalized finding and route metadata it requires, and its executable hypotheses are not directly comparable with abstract search paths. A meaningful family comparison needs one target fixture with valid inputs for both proposers, a common goal and scoring rule, and a known chain outside `CHAIN_TYPES`.

The saved Basket IDOR E1 validation is now a separate positive-control replay.
Its five component annotations are based on the observed owner registration,
owner login, actor registration, actor login, and foreign-basket read. Search
recovered the exact five-component path at rank 1 with one candidate
(`P@1 = 1/1`). The annotations were authored after the outcome was known and
there are no negative labels. The result checks evidence composition and
provenance handling on one known chain. It does not estimate discovery
precision.

The version 1 schema supports multiple positive preconditions and multiple produced capabilities, each bound to its own `(object_type, identity, name)` tuple. A component can therefore mention several separately labelled objects. Pure v1 inputs retain `schema_version: 1` output unchanged.

Optional **version 2** extensions (activating `schema_version: 2` when used) add:

- `node_kind`: `"vulnerability"` (default) or `"functional_gadget"` (intended HTTP-visible features repurposed to consume or amplify state).
- Optional per-predicate `domain` (`credential`, `session`, `object_record`, `config`, `file_resource`, `browser_state`, `network_target`, `runtime_component`) and `status` (`observed`, `inferred`, `assumed`) metadata preserved on candidate transfers without altering exact tuple matching.
- Optional `negative_preconditions` (predicates that must be absent in state, recorded as explicit entry assumptions) and `consumes` (one-shot predicates removed from state after firing).
- Post-search helpers: `reduce_dominated_candidates()` (prunes dominated paths sharing the same host/goal with stronger entry assumptions or longer paths), `score_choke_points()` (ranks bridge nodes shared across candidate paths), and `suggest_followup_recon()` (reports unmet preconditions within each host). Multi-host reports show passive evidence gaps without scanner directions.

These extensions are exercised on synthetic fixtures and the separate Basket
IDOR positive-control replay. They do not establish live target discovery
accuracy.

## Later evaluation protocol

The next study has two distinct checks. A human annotator who cannot see the expected chain or fixture label tests whether the vocabulary can be applied from the finding and its source evidence. System-generated annotations test whether the pipeline can produce usable search inputs. Before either check, freeze a versioned vocabulary and assessment rule. If no independent blind annotator is available, report model annotation comparison as development work, not independent evaluation. For the small gate, the task-level requirement is correct results on both fixtures; per-field agreement is diagnostic. Even if generated annotations pass these synthetic cases, that is not end-to-end discovery on a real target. Larger held-out cases are required for performance estimates.

Validation recipes are a separate record linked to a transition. A search candidate without reviewed, scoped validation records remains blocked from the actionable live list and is counted in diagnostics.
