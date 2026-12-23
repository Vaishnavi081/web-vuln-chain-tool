# Workflow evidence acquisition boundary v1

## Current product paths

The main scan path calls recon scanners, including Katana. Katana crawls
reachable links, parses HTML forms, and extracts endpoints from JavaScript
bundles. The scope contract controls the scanner requests.
[Katana integration](../recon/katana_runner.py) produces scanner route
observations. It does not submit application forms or construct a
cross-principal create-to-read sequence.

The ordinary CLI can import a HAR, normalize it into route hints, and run
profile-free passive candidate analysis. The HAR is supplied to the CLI by the
operator. The CLI does not record the browser session that produced it.
[HAR import and analysis](../main.py) therefore begins after application
interactions have already been captured.

The existing browser observe command launches Playwright and follows the
operator's browsing session. It records selected evidence for browser
disclosure and referrer reviews. Its generic JSON value checks feed those
reviews, while same-origin transaction inventory is not exported as a HAR for
the passive candidate analyzer.
[Browser observation](../web_chain_cli/live_evidence.py) is useful capture
machinery, but it does not currently provide general operation and
value-transfer evidence.

The live profile-free candidate runner uses Katana to acquire routes and form
fields. The tenant-membership interaction harness separately sends a
predeclared sequence of six requests. Its report explicitly leaves those
interaction observations outside the scanner inventory.
[Scanner evaluation](../benchmarking/live_candidate_discovery_eval.py) and
[scripted interaction capture](../benchmarking/capture_tenant_membership_workflow.py)
exercise different acquisition paths.

The authenticated second Katana crawl in main.py runs after a deterministic
chain has already been confirmed and a credential has been extracted. It
revisits routes behind that credential. This expands route coverage for a
known validation context. It does not independently explore application
workflows before candidate construction.

## Finding

The project can collect route and form hints from scanners, and it can analyze
transaction values from an imported HAR. It does not currently join those
capabilities through a product-owned recorder for general same-origin
workflows. The controlled interaction harness fills that gap for fixtures by
encoding the exact registration, login, create, and read requests in code.

This boundary is separate from the query-value candidate result. The
robustness evaluation showed that relationship reasoning receives exact value
flows, including coincidental telemetry values and non-resource workflow
tokens. Improving acquisition will provide more representative transaction
sequences. It will not establish resource identity or entitlement by itself.

## First recorder milestone

The product now has a general browser transaction recorder that turns an
authorized browsing session into a sanitized same-origin interaction artifact
accepted by the existing passive HAR analyzer. It records actual browser
request and response events, timing, operation sequence, operator context
labels, opaque value references, and separate undispatched route hints. Its
capture and privacy contract is documented in
[Browser transaction recorder v1](browser-transaction-recorder-v1.md).

This gives the project a product-owned path from observed application
behavior to normalized workflow evidence. The visible CLI relies on the
operator to exercise the workflow. The repeatable evaluation harness uses
Playwright to click through the page and verifies actual browser network
events. Automated form submission, account creation, and multi-principal
action planning remain separate stages because they can change application
state and require application-specific setup.

The independent local archive workflow evaluation captured four requests and
four responses, distinguished an unvisited Help route as one undispatched hint,
normalized four operations, and recovered one predeclared create-to-read
dependency and interaction link through the unchanged analyzer. One principal
context was reconstructed. No security candidate or validation request was
produced. This demonstrates acquisition and value-flow evidence, not an
authorization finding. The six-case reasoning evaluation remains unchanged
and remains the evidence for the separate resource-semantic weakness.
