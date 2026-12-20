# CASCADE alignment and current limits

The project is CASCADE-aligned in selected capabilities; it is not a CASCADE
implementation. This mapping records what the code now provides and what remains
deliberately absent.

| Layer | Current implementation | Limits |
|---|---|---|
| L0 Scope | `--scope` YAML contract, origin allowlist, denied paths, scanner allowlist and rate caps, Python request budget, kill-switch file, and hash-chained local audit log. | Scanner subprocess requests are rate-limited and origin/path constrained where the tool supports it, but their request totals are not instrumented. A kill switch terminates child scanners and blocks later Python requests; it does not interrupt a Python request already in flight. |
| L1 Knowledge | Finding taxonomy, chain families, offline packet assessment, and optional cited defensive guidance. | No CVE/OSV/GHSA ingestion or advisory-to-action extraction. |
| L2 Belief | Per-run T/F/U facts with finding, scanner, validator, and optional signed lab-oracle provenance. | This is a report-time state store, not a persistent target model or a complete precondition planner. Unknown does not mean false. |
| L3 Planner | LLM proposals, curated chain templates, and a bounded in-memory PDDL-style forward planner that compares candidate plans with graph paths. | Planner actions and hand-defined semantics are candidate-only and unvalidated; no planner action is executed. |
| L4 Hypothesis | Deterministic graph and per-hypothesis validation. | No MCTS, phase masks, or state-distance heuristic. |
| L5 Executor and oracle | Stateful HTTP execution, E0-E2 HTTP response grading, plus opt-in local seeded-canary oracle with signed attestations. | The lab oracle only checks explicitly mapped variables against a private manifest. There is no callback listener, public attestation service, or negative control. |
| L6 Scheduler | One target per run. | No multi-target scheduler or budget queue. |

The defensible current claim is that the tool makes scanner observations,
three-valued belief facts, validation evidence grades, and configured local lab
oracle results separately inspectable. It does not claim CASCADE equivalence,
complete scope containment for opaque third-party scanners, or independent live
verification when no seeded lab oracle is configured.
