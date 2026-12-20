# Local chain fixture

This fixture is intentionally local and contains a login route and an admin
route that returns 403. It exercises scanner normalization and the offline
graph. Neither route establishes an authentication or authorization weakness,
and the fixture has no ground-truth exploit chain.

## Reproduce the scanner-to-chain run

With the project virtualenv active, start the fixture in one terminal:

```sh
./.venv/bin/python fixtures/chain_demo/server.py
```

Then run the read-only scanner exports and build the candidate graph:

```sh
nuclei -u http://127.0.0.1:8765 \
  -t fixtures/chain_demo/nuclei-authn.yaml,fixtures/chain_demo/nuclei-authz.yaml \
  -jsonl -o /tmp/web-chain-demo/nuclei.jsonl
ffuf -u http://127.0.0.1:8765/FUZZ -w fixtures/chain_demo/wordlist.txt \
  -mc 200,403 -of json -o /tmp/web-chain-demo/ffuf.json -s

exploit-chain chain build \
  --nuclei-report /tmp/web-chain-demo/nuclei.jsonl \
  --ffuf-report /tmp/web-chain-demo/ffuf.json \
  -o reports/chain-demo/local-fixture-graph.json
exploit-chain chain propose \
  --graph reports/chain-demo/local-fixture-graph.json \
  --objective security-impact \
  -o reports/chain-demo/local-fixture-chains.json
```

The corrected templates label route observations as `configuration`; ffuf also
keeps a 403 response as a route discovery. The expected result is zero candidate
chains. Earlier saved scanner exports produced two `authn → authz` candidates
because both templates and the ffuf status classifier over-labelled these
routes. [The audit](../../reports/chain-demo/local-fixture-audit.json) preserves
their paths and labels while recording why they are not a chain-discovery result.
An [offline reconstruction](../../reports/chain-demo/local-fixture-corrected-offline.json)
of the corrected route observations has four `configuration` findings and zero
candidate paths; it is not a fresh scanner run.
