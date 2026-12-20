# Week 1 foundation

## Scope

The installed CLI is an evidence collection and review tool with optional
historical dependency assessment. The legacy `main.py` workflow also has
scanner, reasoning and validation components. These workflows remain separate
until their evidence contracts are unified.

The core package is application-independent. Juice Shop is a reference adapter
in `adapters/`, while the generic profile remains the default. Case studies and
evaluation packets are development material and are not implicit production
inputs.

The finding and relationship taxonomy, supported-conclusion rule, and blinded
adjudication procedure are in [week1-taxonomy.md](week1-taxonomy.md). The
source register at
[`research/evaluation/candidate-register.json`](../research/evaluation/candidate-register.json)
contains ten primary-source groups and forty draft packet slots. It is a
planning register only. It contains no ground-truth labels and must be
adjudicated before it is used as an evaluation set.

## Stable report envelope

New reports written through `write_report` include `report_schema_version`,
`tool`, `tool_version`, `run_id`, `created_at`, `mode`, and `conclusion_policy`.
Evidence bundles retain their own `schema_version` because they are a separate
interface consumed by retrieval.

## Supported conclusions

The CLI preserves the distinction between evidence and interpretation.

| Status | Meaning |
|---|---|
| `observed` | Directly recorded by a collector. |
| `reported` | Supplied by a scanner, source document or operator. |
| `inferred` | Proposed interpretation that needs human review. |
| `corroborated` | Supported by independent traceable evidence. |
| `contradicted` | Conflicts with another recorded item. |
| `unknown` | The available evidence does not establish the claim. |

A model response can propose an inferred relationship. It cannot promote that
relationship to corroborated. Human acceptance records an audit decision and
does not independently prove an effect.

## Command boundaries

| Command | Current purpose | Human checkpoint |
|---|---|---|
| `health` | One connectivity sample | Optional comparison review |
| `observe` / `scan` | Passive browser and header evidence | Browser-pair review |
| `bundle` / `retrieve` | Local evidence indexing and ranking | Optional model review |
| `assess` | Passive privacy evidence assessment | Finding and relationship review |
| `dependency-review` | Retrospective three-record assessment | Finding and relationship review |
| `--live` and positional URL | Original scanner/reasoning/validation workflow | Existing authorization and validator gates |

## Week 1 completion criteria

- Core tests pass without a provider key.
- New reports have stable producer metadata.
- Evidence bundle versioning stays separate from the outer report version.
- Generic remains the default profile.
- Development fixtures are documented separately from evaluation data.
- The supported-conclusion policy is present in the repository and reports.
- Candidate packet construction has a fixed four-variant contract per source.
- The evaluation unit is the incident/source. Four variants from one source
  are repeated measures and are not counted as independent cases.
- The current register has ten incident sources and zero independently sourced
  benign, partial-evidence, or unrelated-cooccurrence controls. Those are a
  Week 2 expansion requirement.
- The Week 2 cohort schedule and acceptance criteria are in
  [week2-execution.md](week2-execution.md).
- Four tests are skipped by default because they require Chrome and loopback
  access: `tests/test_evidence_browser.py:13` (three parametrized cases) and
  `tests/test_evidence_browser.py:43` (one case).
- Week 2 model inputs use a neutral relationship-classification task and
  opaque packet-local source pointers. The second reviewer must be assigned by
  the operator before labels are frozen.

## Reproduce the foundation checks

```bash
source .venv/bin/activate
exploit-chain --version
python -m pytest -q
```
