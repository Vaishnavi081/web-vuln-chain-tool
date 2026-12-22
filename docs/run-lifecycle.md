# Run lifecycle

`web_chain_cli.run_lifecycle` coordinates an existing evidence input through
candidate generation, local recipe audit, Tier A preflight, and optional
validation. It begins with a saved capture projected to the input shape shown
in `data/tier_a_measurement/f1/evidence-input.json`; scanner capture remains a
separate stage. The lifecycle report records stage status, input hashes,
candidate parse counts, review events, and redacted validation summaries.

## Classify a saved response without network calls

```bash
python -m web_chain_cli.run_lifecycle \
  evidence-input.json \
  --response private/provider-response.txt \
  -o reports/lifecycle/replay.json
```

This replays the response through the current local parser and review-tier
policy. It sends no provider or target requests. The response itself is not
copied into the report.

## Generate candidates and hold for review

```bash
python -m web_chain_cli.run_lifecycle \
  evidence-input.json \
  -o reports/lifecycle/generated.json
```

This makes one configured provider call and records the normalized result or a
sanitized failure. No target requests run unless `--execute-tier-a` is
specified.

## Run eligible Tier A candidates

```bash
python -m web_chain_cli.run_lifecycle \
  evidence-input.json \
  --response private/provider-response.txt \
  --execute-tier-a \
  --scope config/scope.yaml \
  -o reports/lifecycle/validated.json
```

Execution requires an explicit scope file. The contract must allow the target
origin from the evidence input. Only current-policy, complete, strong, fully
cited Tier A recipes can pass automatic preflight. Other candidates remain
available for manual review. Every request rechecks the active scope, and the
scope kill switch stops the run. The report omits raw provider responses and
uses the existing redacted validation summary.
