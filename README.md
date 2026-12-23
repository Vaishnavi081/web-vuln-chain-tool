# Automated Web Exploit Chain Discovery Tool

This repository contains a scoped live web security tool and separate research
utilities. The live pipeline gathers scanner evidence, builds a deterministic
route queue, and checks two fully specified chain families: mass assignment to
privileged access and cross-account object reads. A model can produce advisory
finding relationships, but it does not select or build executable chain plans.
See [the evidence-grounded relationship methodology](docs/contribution-statement.md)
for the separate packet-assessment work and its limits.

## Project layout

The Week 1 foundation and evidence contract are documented in
[docs/week1-foundation.md](docs/week1-foundation.md). New reports carry an
outer report envelope version. Evidence inventories retain their independent
schema version.

| Location | What lives here |
| --- | --- |
| [web_chain_cli/](web_chain_cli/) | Installed CLI. Start with [monitor.py](web_chain_cli/monitor.py) for command dispatch, [live_evidence.py](web_chain_cli/live_evidence.py) for capture and review, and [evidence_fusion.py](web_chain_cli/evidence_fusion.py) for scanner correlation. The same package contains the referrer check and receiver-log comparison. |
| [main.py](main.py), adapters/, config/, normalize/, reasoning/, recon/, validation/ | Original research pipeline and shared components. |
| [benchmarking/](benchmarking/), [data/](data/), [tests/](tests/) | Evaluation code, fixtures, and automated tests. Earlier CLI module names under benchmarking/ forward to web_chain_cli/. |
| [research/case-studies/](research/case-studies/) | Maine, Massachusetts, Swagger and ReDoc. Each case keeps its scripts, inputs and resulting evidence together. |
| [research/experiments/](research/experiments/) | Blinded comparisons and evidence-fusion experiments, grouped by run. |
| [reports/scans/](reports/scans/), [reports/literature/](reports/literature/), [reports/report_contents/](reports/report_contents/) | Standalone CLI reports, literature surveys, and project report and presentation sources. |
| [ai/](ai/) | Opt-in Phase 10 Gemini/Groq semantic discovery over sanitized operation evidence. See [docs/ai-integration-v1.md](docs/ai-integration-v1.md). |

The separate Phase 11 synthetic discovery comparison is documented in
[docs/ai-semantic-discovery-v1.md](docs/ai-semantic-discovery-v1.md).
The corrected input holdout is summarized in
[docs/ai-discovery-v1-1-evaluation.md](docs/ai-discovery-v1-1-evaluation.md).
The ambiguity and abstention experiment is in
[docs/ai-discovery-v1-2-ambiguity.md](docs/ai-discovery-v1-2-ambiguity.md).
The Phase 11.3 evidence gate and frozen holdout are in
[docs/ai-discovery-v1-3-evidence-gate.md](docs/ai-discovery-v1-3-evidence-gate.md).
The Phase 11.4 evidence levels, local causal fixture, and fresh holdout are in
[docs/ai-discovery-v1-4-causal-gate.md](docs/ai-discovery-v1-4-causal-gate.md).
The Phase 11.5 provider failure diagnosis and offline evidence-gate replay are in
[docs/ai-discovery-v1-5-reliability-diagnosis.md](docs/ai-discovery-v1-5-reliability-diagnosis.md).
The Phase 12 live-product evaluation plan and F1–F7 exit criteria are in
[docs/phase12-fixture-generalization-plan.md](docs/phase12-fixture-generalization-plan.md).
The current evidence and incomplete F1–F7 status are in
[docs/phase12-baseline.md](docs/phase12-baseline.md).
The first unchanged nested-tenant live run and its route-discovery failure are in
[docs/phase12-nested-tenant-first-run.md](docs/phase12-nested-tenant-first-run.md).
Separate route-artifact and profile diagnostics, including the combined E1 result, are in
[docs/phase12-nested-tenant-diagnostics.md](docs/phase12-nested-tenant-diagnostics.md).
The controlled same-resource unauthenticated-baseline replay reached E2; its evidence and remaining route-discovery limits are recorded in that diagnostic and
[reports/phase12/nested-tenant-unauth-baseline-evidence.json](reports/phase12/nested-tenant-unauth-baseline-evidence.json).
Phase 12 reports label E0–E2 as chain-evidence grades and keep route coverage and ledger completeness separate.
The next IDOR evaluation uses a distinct workspace-membership authorization model; its staged live runs are in
[docs/phase12-tenant-membership-evaluation.md](docs/phase12-tenant-membership-evaluation.md).
That evaluation now includes focused positive, negative, incomplete, and ambiguous scenario coverage; only the first two are full CLI runs.
The independent mass-assignment evaluation uses a nested workspace-membership model and records full CLI positive and negative controls in
[docs/phase12-mass-assignment-membership-evaluation.md](docs/phase12-mass-assignment-membership-evaluation.md).
The request lifecycle ledger and measured kill-switch behavior are documented in
[docs/phase12-operational-closure.md](docs/phase12-operational-closure.md), with raw local measurements in
[reports/phase12/kill-switch-measurements.json](reports/phase12/kill-switch-measurements.json).
The product-level boundary between scanner observations, operator profiles,
deterministic contracts, and validation is assessed in
[docs/full-pipeline-capability-assessment.md](docs/full-pipeline-capability-assessment.md).
The profile-free scanner-to-candidate runner, ground truth, raw capture, frozen
discovery output, and first live result are documented in
[docs/live-candidate-discovery-evaluation-v1.md](docs/live-candidate-discovery-evaluation-v1.md).
The profile-free privilege-field comparison across deterministic discovery,
AI-only proposals, and local retrieval is documented in
[docs/privilege-semantic-comparison-v1.md](docs/privilege-semantic-comparison-v1.md).
The factorized v2 research design separates field meaning, directed workflow
evidence, security-effect claims, and offline retrieval scoring in
[docs/privilege-semantic-factorized-evaluation-v2.md](docs/privilege-semantic-factorized-evaluation-v2.md).
The second profile-free live scanner capture, on the tenant-membership IDOR
fixture, is documented in
[docs/live-candidate-discovery-evaluation-v2.md](docs/live-candidate-discovery-evaluation-v2.md).
The follow-up directional ground-truth design and its separate scorer are in
[docs/privilege-semantic-directional-evaluation-v3.md](docs/privilege-semantic-directional-evaluation-v3.md).
V3 reports both ordered-direction and per-case metrics. Its paired Gemini
AI-only/RAG runner and sanitized, hash-locked review bundle are linked from the
same document. The exploratory paired result and its provider-failure limits
are recorded there. RAG added one correct `unknown` judgment in the paired
cohort without adding supported or contradicted discoveries.
The first bounded six-request interaction capture and its preserved
zero-candidate baseline are documented in
[docs/live-candidate-discovery-interaction-capture-v3.md](docs/live-candidate-discovery-interaction-capture-v3.md).
The reviewed Gemini request initially failed at the network layer and
completed on one retry. It classified the captured create-to-read direction
as supported while omitting the reverse direction. Since its input already
contained the locally extracted dependency, this is not evidence of
independent AI relationship discovery. Existing retrieval coverage was empty,
so no distinct RAG request was sent.
The follow-up generic interaction-value extractor and replay now produce
typed response-to-request value-flow links. Value flow alone leaves resource
identity and authorization policy unresolved. The ordinary passive HAR
normalizer now exposes these typed links to the profile-independent
`analyze_passive_candidates` API, and a separate local export-ticket workflow
checks that a benign cross-principal handoff remains semantically unknown and
ineligible for validation. Details are in
[docs/interaction-value-flow-semantics-v2.md](docs/interaction-value-flow-semantics-v2.md).
The earlier candidate replay remains available as historical evidence in
[docs/generic-interaction-evidence-candidate-replay-v1.md](docs/generic-interaction-evidence-candidate-replay-v1.md).
The standard `--har` CLI input now also runs profile-independent passive
candidate analysis and includes provenance, typed value-flow links, unresolved
evidence, and a no-dispatch boundary in the regular JSON report. Exported
reports replace matching concrete HAR paths with normalized route templates,
including matching request-ledger paths. The report integration is described in
[docs/passive-har-cli-report-v2.md](docs/passive-har-cli-report-v2.md). A bounded
loopback run with scanner, HAR, and profile-driven validation is recorded in
[docs/passive-har-live-cli-integration-v1.md](docs/passive-har-live-cli-integration-v1.md).
A paired body, timestamp, request-spacing, duplicate-consumer, and header
robustness evaluation, with a second independent export-ticket workflow, is
recorded in
[docs/passive-har-capture-robustness-v1.md](docs/passive-har-capture-robustness-v1.md).
The precision-aware timing revision and authenticated-principal evidence test
are documented in
[docs/passive-har-timing-and-principal-context-v1.md](docs/passive-har-timing-and-principal-context-v1.md).
The revised timing metrics are saved in
[data/passive_har_capture_robustness_v2/results.json](data/passive_har_capture_robustness_v2/results.json).
Automatic principal-context reconstruction from explicit HAR login responses
is described in
[docs/passive-har-principal-context-reconstruction-v1.md](docs/passive-har-principal-context-reconstruction-v1.md).
Passive HAR analysis also has a conservative resource-identity inference rule
combining repeated response values, resource-shaped JSON locations, matching
create/read route structure, and transaction timing. Its result stays labelled
`inferred`, and candidates remain ineligible for validation while identity
confirmation, authorization-boundary evidence, and a demonstrated effect are
missing. Details are in
[docs/passive-har-resource-identity-inference-v1.md](docs/passive-har-resource-identity-inference-v1.md).
The next evaluation uses a separate per-document sharing fixture to compare
creator, explicitly shared, unshared, and unauthenticated reads. All four
fixture outcomes match the predeclared matrix, while passive analysis keeps
authorization entitlement unresolved and validation disabled. The evaluation
and its limits are documented in
[docs/authorization-boundary-evaluation-v1.md](docs/authorization-boundary-evaluation-v1.md).
The follow-up explicit-grant workflow preserves a typed, inferred record of
grantor, grantee, resource reference, permission, timing, and later reader
context in the ordinary HAR report. It leaves entitlement unresolved and does
not enter validation. In paired enforced and intentionally vulnerable modes,
the analyzer emits one incomplete candidate for an unshared principal's
successful read, while the enforced control emits none. The capture and result
are described in
[docs/authorization-grant-evidence-v1.md](docs/authorization-grant-evidence-v1.md).
The profile-free query-transfer evaluation freezes a zero-candidate baseline,
then replays the same raw capture after query-value correlation was added. It
finds one incomplete create-to-read candidate with no false positives in that
single controlled sample. The test uses a predeclared local interaction flow
and does not demonstrate autonomous scanner-to-workflow discovery. Results are
in [docs/profile-free-transfer-evaluation-v1.md](docs/profile-free-transfer-evaluation-v1.md).
The follow-up six-case robustness evaluation keeps query correlation frozen
while checking unrelated value reuse, echoed workflow tokens, sensitive
parameters, missing values, and competing producers. It found the genuine
relationship, abstained on sensitive, missing and ambiguous cases, and
produced two incomplete IDOR candidates for unrelated or non-resource value
flows. Results and evidence lineage are recorded in
[docs/profile-free-transfer-robustness-evaluation-v1.md](docs/profile-free-transfer-robustness-evaluation-v1.md).
The code-level boundary for workflow acquisition, including the current
scanner, HAR, browser-observe, and fixture-capture paths, is recorded in
[docs/autonomous-workflow-acquisition-boundary-v1.md](docs/autonomous-workflow-acquisition-boundary-v1.md).
The product-owned browser transaction recorder now captures same-origin
requests and responses from an operator-driven browser session, writes a
sanitized HAR-compatible artifact with an integrity manifest, and keeps page
route hints separate from dispatched requests. Its independent local browser
evaluation recovered one create-to-read dependency through the unchanged
analyzer, with no security candidate or validation request. See
[docs/browser-transaction-recorder-v1.md](docs/browser-transaction-recorder-v1.md)
and the saved
[capture](data/browser_transaction_recorder_v1/runs/local-archive-01/capture.har),
[manifest](data/browser_transaction_recorder_v1/runs/local-archive-01/capture.har.manifest.json),
and [result](data/browser_transaction_recorder_v1/runs/local-archive-01/result.json).

Run examples from the project root. Use a fresh filename under `reports/scans/` with `-o` to keep new reports in the same place. Historical runs retain their original evidence and filenames. Some replay scripts also require the original external capture files.

## Current CLI wrapper

The packet, browser, recorder, and report-review commands below are separate
utilities. The main live target command described in section 3 does not pause
for chain approval or final validation judgment. It still requires the
operator's authorization acknowledgment (`-y` for non-interactive use).

### Cited packet assessment and human review

For public evidence excerpts saved as a JSON object with exactly `F1`, `F2`,
and `E1` string fields, run:

```bash
exploit-chain packet-assess packet.json --review --reviewer your-name -o reports/scans/packet-review.json
```

This sends the three supplied excerpts to Groq `openai/gpt-oss-20b`, applies
the neutral relationship task, and verifies that citations quote exact
substrings from the current packet. The existing review console records
accept, reject, correct, or defer decisions for each finding and the proposed
relationship. The report preserves original model reasoning, exact citations,
input and prompt hashes, and reviewer decisions. Citation integrity verifies
references and text. Human review assesses whether those excerpts support the
conclusion. This command uses operator-selected evidence. Retrieval experiments
remain available through `bundle` and `retrieve`.

The current corpus split and evaluation plan are documented in
[docs/week2-replan.md](docs/week2-replan.md). Outage sources are development
material. Security candidates require eligibility screening before evaluation.

### One-command live header scan and browser review

    exploit-chain scan "$APP_URL" --seconds 90 -o "scan-$(date +%Y%m%d-%H%M%S).json"

The header scan sends one unauthenticated GET to the supplied URL and records
the status, media type and missing headers. It does not follow redirects.
Use the opened Chrome window normally. At the end the CLI shows the evidence
IDs and review question for each observed pair and lists any applicable
scanner findings. This command performs local review and stops before validation.
The output includes scanner findings even when there are no browser pairs.

### Live browser evidence and human review

Run `exploit-chain observe "$APP_URL" -o review.json` and use the opened
browser to exercise the workflow you want to review. Use a fresh output path.
For unattended observation of initial page activity, add `--headless --seconds 10`.
Use `exploit-chain observe --help` for capture options.

### Browser transaction recording

Run the recorder with an authorized starting page and an opaque principal
label.

    exploit-chain record "$APP_URL" --principal-ref operator-a -o capture.har

The recorder keeps same-origin dispatched requests and observed responses,
sanitizes request and response values, and writes `capture.har.manifest.json`
with the artifact SHA-256. Links and forms found on a page appear as separate
route hints and do not count as dispatched operations. Close the browser tab
to finish early. Use `exploit-chain record --help` for duration and browser
options.

To combine a new marker-free browser capture with an existing detailed scanner
report from this CLI, use one command:

    exploit-chain --evidence "$APP_URL" --scanner-report scan.json -o combined-review.json

The `--scanner-report` input must be a detailed report containing the target
and normalized `findings` array, such as a report from the full `--live`
pipeline. A header-only report produced by `scan` is not compatible with this
scanner-attribution mode and will be rejected; use it as a standalone review
artifact instead.

For each observed pair, the reviewer joins the source observation to scanner
findings on the same origin and exact URL path (queries ignored). It uses TF-IDF
over rule IDs, matcher names, response metadata and descriptions of header
semantics. The report saves the full ranking and sends up to five positive
matches to the configured LLM. The prompt includes check identifiers, bounded
protocol metadata and observation types. Raw bodies and header values are
excluded. Missing response fields remain unknown. The model may select
a supporting finding or abstain. No live scanner or validator is invoked by this
command. The terminal and report distinguish a proposed association from the
observed browser match and list what to verify for each. S1 refers to the first
entry in the input report's findings array, S2 to the second, and so on.
Same-path matches can span different records, roles, or software versions.
Every retrieved alternative gets a cited assessment. Sharing a route alone
requires abstention. Currently the independent corroboration check covers
named missing security headers measured on the browser's JSON response and
reported by a successful scanner matcher. The report records configuration corroboration separately
from link eligibility. Each retrieved header has resource, direction and
effect prerequisites. Current value-in-request and visible-text observations
alone leave these prerequisites unmet and the model receives an abstention-only
review. The report preserves the observed browser pair and retrieval ranking. Older browser reports without these measurements cannot
satisfy that check.
An unavailable model, invalid citation, or missing match leaves the browser
evidence intact. Summary-only scanner reports lack the required findings.

With the browser extra installed, run `exploit-chain --evidence "$APP_URL" -o review.json`
and browse normally. The default mode finds same-origin JSON strings that later
match a complete visible line in the main tab. It groups matches by source route,
destination route and signal type. The terminal and JSON report identify the
observations and explain what a reviewer needs to check. Email-shaped values
raise an audience/ownership question. A public cache directive adds a cache-policy
question. Other matches are ordinary data-flow candidates. These checks use no
application adapter, external model, credentials from another session or extra probes.
The observer indexes up to 4096 session-keyed value hashes and samples bounded
visible text. Numeric IDs, reformatted text and unobserved screens can be missed.
URLs in command examples below use operator markers for targeted comparisons.

Use repeatable `--api-origin https://api.example.org` to index JSON responses from explicitly named API origins during marker-free observation. API matches include exact strings and space-joined text fields from one parent and one child record. Query and form field names may appear in the local report. The combined review can send generic API match metadata to the model separately from scanner attribution.

Marker-free capture can match the most recent trusted main-frame click to an outgoing cross-origin field within five seconds on the same route. It fingerprints bounded visible text and recognizes structured JSON objects and arrays sent as `text/plain`. A match identifies the local field path and prompts review of the recipient and purpose. A historical HAR without an independent click observation cannot establish that source.

Marker-free capture also compares strings already observed in first-party JSON
or the main page's query parameters with subsequent HTTP(S) requests from a
first-party frame to another origin (scheme, hostname or port differs).
It checks whole decoded query and form values and JSON string values, trimming
outer whitespace. A matched request can also produce a candidate when Chrome reports a network
failure or blocks the response. The report records that browser outcome with an
unknown status. Recipient-side records are needed to establish receipt.
The report includes the source and request evidence IDs, a session-specific
value reference, destination origin, method, field location and response status.
Compare the recipient and purpose with the application's approved data flows.
A match may be coincidental or an intended integration. The browser alone
cannot establish recipient-side storage, use or even network receipt when a
cache or service worker serves the response.

Marker-free capture also records a separate observation for direct cross-origin
fetch/XHR requests from a captured main-frame HTML document. It records a
session-specific document route ID, presence of the document's Referrer-Policy
response header and a classification of the outgoing Referer. Raw Referer
values are discarded. The document observation retrieves scanner findings for
its own route. A missing policy on that document and an observed outgoing
Referer containing the source origin can support a human review question about
the recipient. A missing header alone cannot establish causation or a privacy
violation. Unavailable header observations remain unknown.

The value-matching check excludes cookies, authorization headers, URL paths, multipart
uploads and WebSocket frames. Body parsing is limited to 64 KiB. The capture
does not replay traffic. Its 12-pair limit is shared with visible-text matches.

Install the optional capture dependency in the project's virtual environment with
`python -m pip install -e '.[evidence]'`. This mode uses the installed Google
Chrome browser in a fresh session. For Juice Shop, choose an exact public product
name from your own instance and supply its URL and that name:

    exploit-chain --evidence "$JUICE_SHOP_URL" --marker "$PUBLIC_PRODUCT_NAME" -o juice-review.json

Browse the catalog in the opened tab. A same-origin JSON response containing the
exact string and a visible page containing that text generate two evidence IDs.
Close the tab or wait for the timer, then review the pair in the terminal.
The marker is operator-supplied. Seeing the same value in a response and on screen
supports a correlation only. A public product is an example of expected sharing.

For a second live app, start the bundled reading room from the repository root:

    python -m http.server 8765 --bind 127.0.0.1 --directory data/evidence_demo

In another terminal run:

    exploit-chain --evidence http://127.0.0.1:8765 --marker 'Orchid Atlas 47' -o library-review.json

Click **Show featured title**. Review the pair as expected sharing and record
the public catalogue policy as your reason. Repeat with marker `QA-SHELF-817`
and a new output path. This shelf code is present in JSON but never displayed,
so the expected result is one observation and zero pairs.

Both commands use the same observer without app profiles or API keys.
The report retains elapsed times, evidence types, session-specific route hashes,
and review decisions. It omits raw bodies, query strings, headers and the marker.
Reviewer notes are saved as entered. The observer samples the main tab's visible
text and inspects successful JSON requests. It deduplicates by evidence type and
URL path, retaining up to 200 observations and 12 pairs. Hidden tabs, transient
text, cached data, numeric identifiers and other response formats may yield no pair.

The installed command supports the live pipeline and online health checks. A bare
positional target dispatches to the complete live research pipeline.

    exploit-chain --online http://localhost:8000/health -o first.json
    exploit-chain --health http://localhost:8000/health --compare first.json -o second.json
    exploit-chain --benchmark report.json labels.json
    exploit-chain --benchmark report.json labels.json --compare second-report.json
    exploit-chain --benchmark report.json labels.json --review grades.json
    exploit-chain --benchmark --suite manifest.json

Run the complete authorized research pipeline through the installed wrapper

    exploit-chain --live http://127.0.0.1:8080 -s katana,ffuf -y -o report.json

Live mode delegates to the existing pipeline in `main.py`. It performs the
authorization acknowledgement, URL preflight, selected scanner runs, finding
normalization, LLM/RAG reasoning, and adaptive chain validation. Scanner
choices are `nuclei`, `ffuf`, `katana`, and `arjun`.

Place `--benchmark` first. It reads saved detailed research reports and matching labels locally and prints JSON. Health samples do not contain the required research data. The reported reasoning mode and RAG setting describe the saved run. Evaluation makes no model or target requests.

Use your own read-only health URL. Each call makes one GET without retries or redirect following. The eight-second socket timeout applies per operation. A 2xx returns exit code 0, other health outcomes return 1 and input or file errors return 2. Output files must be new. Keep the URL identical when comparing samples. The endpoint hash permits correlation. Header presence alone does not establish that a policy is effective. Timing runs through receipt of response headers. A single sample cannot establish long-term uptime.

## 1. What this project is

This project is a command-line tool for studying how several small web application weaknesses can be connected into one larger attack path.

A normal scanner may report that a login endpoint exists, that a user API is available, or that a configuration file is exposed. Those findings are useful individually, but a CTF challenge often requires several actions in sequence. For example, a token obtained from one request may be needed in a later request, or an exposed user identifier may need to be combined with a missing access check.

The live CLI discovers the target's attack surface, organizes scanner output,
and evaluates two deterministic chain contracts against the supplied target.
Model-generated relationship proposals are advisory and do not construct
executable requests. A chain can receive the pipeline status `confirmed` when
its final-effect assertion passes; the separate evidence grade requires
explicit corroboration before it is called independently verified (`E2`).

The default workflow is designed for arbitrary CTF targets and authorized security labs. Juice Shop is supported through an optional compatibility profile for reproducible demonstrations.

## 2. What the tool can do now

The live CLI can:

- accept a target URL and enforce an origin-scoped request budget, rate limit,
  validation reserve, response limits, deadline, and kill switch
- run Katana and FFUF for initial discovery, then build a deterministic route
  queue from same-scope observed routes
- send the queue to Nuclei and Arjun; Arjun does not require a pre-existing
  query string and omits routes identified as static resources from observed
  resource metadata
- verify suspected FFUF SPA fallback routes before adding them as endpoint
  observations, and report rejected, pending, and budget-skipped routes
- normalize and deduplicate scanner findings while retaining their sources
- evaluate mass assignment to privileged access and cross-account object reads
  using deterministic contracts and application-profile conventions
- abstain when the route, operation, or final-effect evidence needed by a
  contract is missing or conflicting
- validate each bounded request with a separate scope check and keep session
  state isolated per hypothesis
- extract response values and test explicit status, body, JSON-path, regex, and
  header assertions
- print a beginner-readable summary with chain steps or individual findings,
  and export evidence and scanner coverage as JSON
- produce optional model-assisted relationship proposals for review; these
  proposals do not execute requests or count as confirmed results

The repository also includes offline evidence-assessment and saved-response
replay utilities. Those workflows are separate from live chain selection.

## 3. Main idea in one example

### One-command live run

Run the complete live pipeline with the target URL and the explicit
authorization acknowledgment:

    exploit-chain https://authorized-target.example -y

The positional URL selects the live pipeline. The CLI discovers available
scanner binaries in `PATH`, enables RAG and hybrid reasoning for advisory
finding-first proposals, and enables adaptive validation. It runs
reconnaissance, normalization, deterministic chain-contract binding, automated
in-scope preflight, bounded validation, evidence grading, and the terminal
summary. Missing scanner binaries are shown as unavailable. Executable chain
selection and step construction remain deterministic; model proposals are
advisory. Without `-y`, the CLI asks the operator to acknowledge authorization
before making requests.

The live pipeline has no human approval or final-review prompts. `-y`
acknowledges authorization for the target. Only plans built by the two
deterministic chain contracts enter validation; advisory model proposals and
other catalogue families do not. Every request passes the active scope and
kill-switch checks before execution. The final status comes from the machine's
evidence checks, with no human judgment recorded or inferred.

The terminal summary is the primary user-facing result. It always keeps
standalone findings visible even when no chain is proposed or no chain is
confirmed. Each finding includes plain-language meaning, what remains
unvalidated, and a bounded replay/comparison recipe. Each chain hypothesis
includes its supporting observation IDs, observed step results, and copy/paste
curl-style validation steps with captured credentials redacted. JSON export via
`-o` is optional and is for machine review; a separate Markdown report is not
required for understanding a run.

RAG retrieves scan findings and a small curated catalog of OWASP guidance.
Finding-first proposals additionally receive up to two structured CWE background
records per finding from the bundled MITRE CWE 5.1 weakness catalog. Exact CWE identifiers take priority.
Other matches use BM25 by default. `--knowledge-retrieval hybrid` selects
hybrid BM25 and semantic ranking when the optional Model2Vec package and model
are already installed locally, falling back to BM25 otherwise. The live scan
does not download an embedding model. Retrieved records carry source links, the catalog
version and publication date, and a matching method. They provide background rather than evidence that a
weakness exists in the target. Proposal source IDs are checked against records
retrieved for their cited findings, while relevance and target impact remain
unvalidated. These proposals stay advisory and do not send requests.
Individual model claims can carry finding and background citations. If the model
omits claim-level citations, the CLI says so and retains proposal-level references.
Server product headers and Nuclei template metadata are kept with separate sources.
The template's product and version fields describe the template and do not establish
the target's installed product or version.
`--no-rag` disables this background retrieval. The catalog does not currently
include CVE or CISA KEV records, and scan outcomes do not update it.
When relevant sources exist, the CLI shows their titles, links, short summaries,
and limits alongside standalone findings and chain hypotheses. Guidance is
general background. Target-specific claims still need evidence from the current
run.

Adaptive and batch validation execute a bound contract plan after its in-scope
preflight. Each step receives another scope and action-bounds check immediately
before it can run. Model-generated search recipes are not part of the live
execution path. The JSON report records automated gate decisions separately
from machine validation results. The system does not treat a proposal or
confidence score as proof.

When LLM reasoning is enabled, a finding-first advisory pass also proposes up to
five possible relationships or standalone observations from at most 25 finding
records. Its model prompt contains only finding IDs, primary classes, finding
types, and safe route templates; query values are replaced with a benign marker.
It omits request and response content, credentials, status values, and scanner
metadata. It checks that cited finding IDs were supplied to the model; it does
not prove the citations support the claims. These proposals never execute HTTP
requests, and the terminal presents their assumptions and missing evidence.
Family hypotheses use the same proposal fields in detailed reports. Advisory
proposals do not receive a human judgment or count as validated findings in the
live pipeline.
Any planner reference on an advisory proposal means only that the same finding
IDs support a planner candidate. It does not validate the proposed relationship.

Suppose reconnaissance discovers these routes:

    /login
    /users/12
    /users/13

When a selected contract can bind the required operations and response fields,
it builds and checks a sequence such as:

    1. Send a login request.
    2. Extract the returned session token.
    3. Place the token in the next request.
    4. Request another user's object.
    5. Check whether the response contains the expected data.

The validator performs the bound requests in order. Route presence alone does
not confirm the chain. Each request must satisfy its assertions, and the final
step must pass the contract's explicit effect check.

## 4. Complete backend flow

    Target URL
        ↓
    Reconnaissance
        ↓
    Normalization and deduplication
        ↓
    Deterministic chain-contract selection and binding
        ↓
    Automated scope and action preflight
        ↓
    Scope-checked automatic validation
        ↓
    Stepwise HTTP validation and evidence classification
        ↓
    Metrics and report export

### 4.1 Target and authorization input

The target can be supplied as a positional argument or with the target option. Cookies and headers can be supplied for an already authenticated user.

    exploit-chain http://127.0.0.1:8080 -y
    exploit-chain --target http://challenge.local:8000 -b "session=abc123" -y
    exploit-chain http://challenge.local:8000 -H "Authorization: Bearer TOKEN" -y

The CLI keeps authentication separate from ordinary request headers. A User-Agent or debugging header does not cause the tool to assume that an authenticated session exists.

### 4.2 Reconnaissance stage

The reconnaissance stage launches the selected command-line scanners.

| Scanner | Function in this project |
|---|---|
| Nuclei | Checks known vulnerability and configuration templates |
| ffuf | Searches for hidden paths and files using a wordlist |
| Katana | Crawls links, forms, and JavaScript-discovered endpoints |
| Arjun | Searches for hidden GET and POST parameters |

The default scanner set is Katana followed by FFUF. The stages run serially by
default to reduce overlapping request bursts; `RECON_CONCURRENCY` controls the
number of initial scanners allowed to overlap. `--aggressive` selects Katana,
FFUF, Nuclei, and Arjun; `--scanners` lets you choose an exact set. Scanner
outputs are stored in a run-specific directory under `data/raw/`. After Katana
and FFUF complete, the pipeline builds a deterministic, same-scope route queue
from the supplied URL and their route evidence. Query values and fragments are
removed before follow-up scanning. Nuclei receives the queue as a target list;
Nuclei matches can add routes before Arjun runs. Arjun receives a batch of
queued routes even when they have no query string. Its input omits routes
identified as scripts, stylesheets, or static media from observed metadata;
unknown or mixed route evidence stays eligible.

Suspected FFUF SPA routes are checked against the supplied target's response.
Routes returning the same shell are excluded from follow-up endpoint scanning;
404/410 routes are rejected; differing responses can enter the queue. Network,
response-limit, and budget interruptions remain pending or are reported as
skipped. Scanner status includes completed, empty, unavailable, failed,
timed_out, missing_output, skipped_due_to_budget, disabled, or not_run. The
report lists routes submitted and skipped for each follow-up scanner and counts
metered requests. Nuclei and Arjun do not expose reliable per-route completion,
so the report does not claim that every submitted route was examined.

Use `--scope config/scope.yaml` to apply a versioned YAML scope contract. Start
from [`config/scope.example.yaml`](config/scope.example.yaml) and replace the
loopback origin with an authorized target. The contract supports allowed origins,
denied paths, scanner allowlists, per-scanner request rates, one shared HTTP
request budget and rate, a reserved validation allowance, a kill-switch file,
run deadline, response byte limits, an optional target CA bundle, and a private
hash-chained JSONL audit log. Python
validation and the HTTP traffic from Katana, FFUF, Nuclei, and Arjun all pass
through the same local request meter. The meter checks origin and denied paths
on every request, including requests after redirects, and records aggregate and
per-scanner totals.

Scanner traffic stops when it reaches the shared budget minus the validation
reserve. This leaves room for the bounded chain checks; those checks still stop
at the total cap. Nuclei is restricted to HTTP templates so its other protocols
do not bypass HTTP accounting. The default request limit and rate also apply
without a scope file. Create the configured kill-switch file during a run to
stop active scanner subprocesses and block later requests. A request already
dispatched upstream may finish before the stop takes effect.

Scanner rate caps are passed to Katana, FFUF, Nuclei, and Arjun. Katana also
receives explicit in-scope URL patterns; the local meter applies origin and path
checks to every scanner request. Redirects are disabled where a scanner offers
that option, and followed redirects are checked by the meter. Scanner requests
and Python requests are counted together. The CLI prints total and per-scanner
counts in its summary. The default scope (without `--scope`) restricts the
target to its exact origin and applies conservative run-wide limits, but does
not create an audit log or kill-switch file.

The example contract allows Katana only, so run it with:

    python main.py http://127.0.0.1:8765 --scope config/scope.yaml --scanners katana -y

    exploit-chain http://challenge.local:8000 --scanners katana,arjun -y

### 4.3 Normalization stage

Each scanner uses a different output format. The normalizer converts them into small finding records.

    {
      "type": "hidden_endpoint",
      "value": "/api/users",
      "source": "ffuf",
      "severity": "info",
      "detail": "status=401 length=512"
    }

The normalizer ignores malformed records, handles missing output files, classifies endpoint and token-related findings, prefers the more informative duplicate record, and keeps findings from different scanners distinguishable.

Katana response bodies are also checked for explicit same-origin JavaScript
request calls, including `fetch`, Axios, XHR and Angular `HttpClient` calls.
These become `discovered_endpoint` records with source `katana_js_route` and
retain the literal method and route. This does not execute JavaScript or infer
that a route is vulnerable. A selected application profile can supply a
missing login, registration or protected route as a `declared_endpoint` with
source `profile`; the report labels it as operator-declared and not independently
reached by a scanner. Route-gated plans may use either source while keeping
that provenance visible.

For ffuf, three or more distinct HTML HTTP 200 paths with the same response
length, word count, and line count are grouped as suspected SPA fallbacks. The
pipeline compares each in-scope candidate response with the supplied target's
shell response. A differing response becomes an endpoint observation; a shell
match is excluded from follow-up endpoint scanning; a 404/410 is rejected; and
network, response-limit, or budget interruptions remain explicitly pending or
skipped. The detailed report retains each route's verification result. A
different response establishes route behavior only; it does not establish a
vulnerability.

Chain outcome summaries do not count a successful status-only response from a static asset as partial evidence. A meaningful intermediate result on an application route can still be reported as partial while final impact remains unconfirmed.

### 4.4 Chain selection

The wider catalogue contains research and advisory patterns, but the unattended
live pipeline currently evaluates only two deterministic contracts: mass
assignment leading to privileged access, and cross-account object reads. A
contract binds its request slots to in-scope observed operations and selected
profile conventions, then requires an explicit final-effect check. A model does
not select a chain or construct executable steps. If routes, operation details,
or profile conventions needed by a contract are missing or conflict, the tool
abstains.

`LIMITED_AUTOMATED_CHAIN_TYPES` in `config/settings.py` controls the unattended
chain families. The broader catalogue can contain advisory or research patterns
without making them executable in the live pipeline.

### 4.5 Reasoning stage

The live pipeline does not ask a model to select a chain or build executable
steps. Deterministic contracts check structured observations and any selected
application profile, then bind their request slots to observed operations. If a
required route, method, field, or effect check cannot be bound, the contract
abstains. This keeps missing information from turning into a guessed request.

RAG and hybrid reasoning support the separate finding-first advisory pass. It
retrieves relevant finding and background records to describe possible
relationships; those proposals do not choose or modify executable chain plans.
The live pipeline does not use a persistent embedding database; the finding
index is rebuilt from the current run's findings.

    exploit-chain http://challenge.local:8000 --rag -y

The adaptive executor is enabled by default. It executes one in-scope request
step at a time and records the response. The live CLI uses deterministic
continuation and does not use model-generated repair or continuation decisions.
Use `--no-adaptive` to run the batch validator for comparison.

The live CLI disables model generation, repair, and continuation for executable
plans. Lower-level APIs may expose optional model controls, but they are not
used by the unattended command described here:

The validator continues only when the contract's assertions and state
dependencies permit the next bound step. Missing or ambiguous assertions stop
the chain; bounded request and scope checks still apply before each step.

Successful HTML responses also contribute bounded, same-origin discovery
evidence. The executor records form actions (including method and input names),
links, scripts, and stylesheet references for the next reasoning/reporting pass;
it does not submit forms or assume that a discovered endpoint is vulnerable.
External and non-HTTP references are ignored. A flag-shaped marker is recorded
only for recognizable values such as `picoCTF{...}`, `CTF{...}`, `HTB{...}`,
`THM{...}`, `DUCTF{...}`, `uiuctf{...}`, `lactf{...}`, `buckeye{...}`, or
`flag{...}`; the word "flag" in challenge prose is not evidence of a secret.

When a read-only hypothesis step receives a 403 or 404, the adaptive executor
may try one previously discovered same-origin link (or same-method form) that
has not already been attempted, while preserving the original assertion. This
retry is capped at 20 discovered references per hypothesis and never applies to
mutating methods or cross-method form guesses. JavaScript and CSS contents are
not parsed for routes; only their HTML references are recorded.

HTML forms and same-origin references discovered in successful responses are
recorded as bounded observations; the executor does not submit those forms.
File-upload, race, and other catalogue families are outside the two-family
unattended validation scope. The main live CLI uses deterministic continuation
and no model-generated repair.

### 4.6 HTTP validation stage

The validator checks whether a proposed chain works on the real target. Each hypothesis receives its own HTTP session, keeping cookies and state isolated between competing hypotheses.

Example request step:

    {
      "method": "POST",
      "path": "/login",
      "headers": {"Content-Type": "application/json"},
      "body": {"username": "admin", "password": "test"},
      "expect": {"status_in": [200, 302]},
      "extract": {"token": "data.token"}
    }

A later step can use the extracted value:

    {
      "method": "GET",
      "path": "/admin",
      "headers": {"Authorization": "Bearer {{token}}"},
      "expect": {"status": 200}
    }

Supported extraction sources include JSON dot paths, regular expressions over response text, response headers, and response cookies. Missing variables are treated as dependency failures. A request containing an unresolved variable is never sent.

The validator supports JSON bodies, form bodies, query parameters, raw text, redirect control, response headers, body matching, JSON path checks, exact JSON-value checks, and JSON comparisons against extracted principal values.

### Principal baselines for JWT and IDOR chains

JWT escalation plans include a preflighted request to the same protected resource using the ordinary session before the forge action. That request must be denied. If the ordinary session already gets a successful response, the validator stops before forging and records the escalation as inconclusive.

IDOR/BOLA plans need a regular-user principal's ID and role, then an explicit comparison between an observed object-owner field and that principal ID. A successful status by itself is not an IDOR result. Known admin sessions suppress duplicate JWT hypotheses, and known non-regular sessions suppress IDOR hypotheses in the authenticated reasoning pass. Unknown role labels do not get guessed, so the claim remains inconclusive until a usable baseline is observed.

### 4.7 JWT helper

The JWT helper can create candidate tokens using alg=none, HS256 with a supplied secret, or RS256 with a supplied private key. It can copy the structure of a captured token and apply selected claim changes. The validator can pass the generated token into a later HTTP request.

### 4.8 Outcome classification

| Outcome | Meaning |
|---|---|
| Confirmed | The complete chain passed and the final exact-effect assertion passed |
| Observed | A probe produced an interesting result, but the complete effect was not proven |
| Suspected | The final confirmation assertion did not pass consistently or did not match |
| Failed | A request or ordinary step assertion failed |
| Inconclusive | A dependency, transport, or unsuitable principal baseline prevented a conclusion |

An ordinary 200 response is not enough to confirm privilege escalation, RCE, deserialization, or a race condition. The final workflow must define the exact result that supports the claimed effect. This pipeline's `confirmed` status records that its final assertion passed once; it does not itself mean independently verified.

SSTI currently supports alternative syntax probes. It tries one syntax at a time and stops after a matching evaluation response. This demonstrates template evaluation, while command execution remains a separate follow-up capability.

## 5. Target profiles

The default profile is `auto`. The tool selects a built-in profile only when
all of its distinctive route-signature paths are present in the scan or
imported route records. Runs without a matching signature use generic
conventions. Pass `--profile generic` to explicitly disable detection.

Generic mode is intended for CTF challenges and unknown web applications. It preserves routes found by reconnaissance and does not rewrite them to a known application's API paths.

    exploit-chain http://challenge.local:8000 --profile generic -y

The optional juice-shop profile contains known request conventions used by the seeded local demonstration. Missing profile routes are added as operator-declared route records; they remain distinct from scanner-discovered routes in the report.

    exploit-chain http://127.0.0.1:3000 --profile juice-shop -y

Profiles can be built in or supplied as local JSON/YAML files. A custom profile
keeps route names and JSON field paths outside the chain logic. The
`multi_session_idor_read` workflow is proposed only when all configured routes
were observed in scan or imported route records. The selected profile supplies
the request methods and response shapes. The profile alone does not count as
route evidence. The validator creates two fresh regular accounts, establishes
or creates an owner-bound object, checks the owner read, then checks the second
account's read and compares owner IDs.

See [`docs/APP_PROFILES.md`](docs/APP_PROFILES.md) for a profile example and
the supported shape.

The unattended pipeline currently validates two deterministic chain contracts:
mass assignment to privileged access and cross-account object reads. Shared
code uses the profile and observed operation metadata for routes, fields,
headers, and exact effect checks. It abstains when those details are absent or
imported security metadata conflicts. Other catalogue families, including the
profile-described unsigned-JWT check, are not auto-preflighted.

The live pipeline does not execute model-generated validation candidates. Its
automated scope is limited to the two deterministic contracts described above;
other known chain families may appear in advisory or research workflows but do
not enter unattended validation.

This is not a claim that an arbitrary URL alone can expose every chain. Targets
with workflows the scanners cannot describe need a matching OpenAPI/HAR route
inventory and an application profile. A missing contract is reported as an
abstention, not as evidence that the target is safe.

The `test-fixture` profile pairs with the loopback-only positive application in
[`fixtures/positive_chain/`](fixtures/positive_chain/). Its focused integration
tests check the mass-assignment chain and a two-user IDOR chain. A second local
fixture uses a custom profile with different routes and nested JSON fields:

    ./.venv/bin/python -m pytest -q tests/test_positive_chain_fixture.py

This exercises the deterministic planner and HTTP validator. It does not measure
scanner discovery or model-generated proposal quality.

## 6. LLM providers

The reasoning stage supports Ollama for a local model, Groq, Google Gemini, and Anthropic. Select a provider through the environment file.

The default cloud configuration uses Groq's currently supported GPT-OSS model:

    GROQ_API_KEY=your_key
    LLM_PROVIDER=groq
    LLM_MODEL=openai/gpt-oss-20b

Gemini can be selected explicitly with a model available to your account, for
example `LLM_PROVIDER=gemini` and `LLM_MODEL=gemini-3.1-flash-lite`.

    LLM_PROVIDER=ollama
    OLLAMA_BASE_URL=http://localhost:11434
    OLLAMA_MODEL=llama3.2

The client has timeouts, retry handling, provider fallback, and JSON response
parsing. Groq GPT-OSS requests use low reasoning effort so the answer remains
within the output budget. If a Groq account rejects server-side JSON mode, the
client retries once with a JSON-only prompt. Model availability affects the
advisory finding-first proposals; deterministic executable chain plans do not
depend on a model response.

## 7. Configuration

Important settings can be placed in the environment file.

    TARGET_URL=http://127.0.0.1:8080
    ENABLED_SCANNERS=katana,ffuf
    RECON_CONCURRENCY=1
    RECON_TIMEOUT=120
    ARJUN_TIMEOUT=60
    NUCLEI_TAGS=sqli,ssrf,xxe,idor,bola,authz,cors,csrf,jwt,redirect,auth,bypass,exposure,ssti,upload
    NUCLEI_CONCURRENCY=3
    LLM_TIMEOUT=120
    LLM_MAX_TOKENS=2048
    LLM_CONFIDENCE_THRESHOLD=0.5
    AGENTIC_RAG_ENABLED=true
    FFUF_WORDLIST=/path/to/wordlist.txt
    REQUESTS_VERIFY=true

TLS certificate verification is enabled by default for validation requests.
Set `REQUESTS_VERIFY=false` only for a controlled challenge using a self-signed
certificate. This disables certificate checks for the validation HTTP client.

Scanner-specific settings include concurrency, rate limits, wordlists, and crawl depth. The corresponding runner modules are in recon/.

## 8. Installation and basic use

    python -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

Install the external scanners needed for the selected run. The tool prints a clear message when an optional scanner is unavailable.

Run the default lightweight surface scan (Katana, then FFUF):

    python main.py http://challenge.local:8000 -y

Run the full scanner set serially:

    python main.py http://challenge.local:8000 --aggressive -y

Choose a specific scanner set:

    python main.py http://challenge.local:8000 --scanners katana,arjun --profile generic -y

Export a report:

    python main.py http://challenge.local:8000 --profile generic --output report.json -y

The JSON report contains the target, run ID and artifact directory, scanner outcomes,
profile, normalized findings, proposed hypotheses, confirmed chains, execution evidence,
curl examples, and benchmark metrics. A run with no normalized findings still writes
an empty-result report and continues through final reporting. When `--output report.json`
is supplied, the live run writes only the requested JSON file. The default terminal
summary starts with a clear chain verdict. Confirmed chains are highlighted with a
bold plain-language explanation of how the vulnerabilities connect, followed by
numbered reproduction steps, commands, and observed results. Redacted test values are
explained so users know which values to carry between steps. If no chain is confirmed,
the summary shows successful intermediate checks and the strongest individual findings
or unconfirmed leads with available reproduction commands. Repeated scanner observations
stay in the JSON report.
Use `--verbose-report` to print the full technical finding and validation detail in the
terminal. `--summary-only` keeps the terminal and JSON output aggregate-only. Missing
findings do not establish that the target is secure.
The JSON remains the machine-readable source of truth; existing JSON reports can
also be rendered later with `exploit-chain report report.json -o report.md`.

The validation summary grades recorded evidence separately from the legacy
hypothesis status. The unattended live run does not collect a human validation
decision.
E0 means no strong, specific passing assertion was recorded and is `unsubstantiated`;
E1 means a strong assertion was observed once; E2 requires a strong final-effect assertion
and a distinct successful independent observation. A source label by itself does not count
as corroboration. Only E2 is shown as `verified`. A chain can have status
`confirmed` when its contract's final-effect assertion passes, while still
needing the distinct corroborating observation required for E2. Without
`--lab-oracle`, the validator has no separate seeded lab oracle; the contract's
response assertions remain the basis for its result.

Findings also carry their own evidence grade, separate from chain evidence. A
single specific Nuclei match can be E1; endpoint reachability or a status 200/201
alone stays E0. E2 requires strong final-effect evidence and a distinct
corroborating observation attached to that same finding. Evidence from a chain
is not copied onto each finding it used. E1 is an observation, not independent
confirmation; the CLI lists only E2 findings as independently verified. The
current pipeline does not generate a separate active validation request for
every standalone finding, so an E0 finding can remain unvalidated even when a
related chain was attempted.

For an explicitly seeded local lab, `--lab-oracle config/lab-oracle.json` enables
independent canary checks. Copy [`config/lab-oracle.example.json`](config/lab-oracle.example.json),
replace its target and extraction variable, create a separate random key file, and
set both files to mode `600`. The manifest stores SHA-256 hashes, not the canary
values. A configured chain is marked confirmed only when the extracted value matches
its seeded canary and the local HMAC attestation verifies; chains without a mapping
remain observed. The candidate is removed from the reportable extraction context and
redacted from recorded evidence. This is a local lab trust mechanism, not a hosted or
publicly verifiable attestation service. E0-E2 still describe HTTP response evidence;
the CLI shows oracle matches separately. No callback listener is implemented yet.

Example key setup:

    cp config/lab-oracle.example.json config/lab-oracle.json
    chmod 600 config/lab-oracle.json
    umask 077
    openssl rand -hex 32 > config/lab-oracle.key
    chmod 600 config/lab-oracle.key

The example manifest shows the schema using the fixture's demo canary. Its
`candidate_from` name must match a value extracted by the selected hypothesis,
and its chain mapping must represent the effect actually seeded in your lab.
`fixtures/chain_demo` is route-only and does not demonstrate a path-traversal
vulnerability; the example mapping alone is not evidence of one. Use `--scope`
at the same time so the oracle target and live run share the same origin allowlist.

Katana normalization extracts explicit same-origin request metadata from inline JavaScript:
method, content type, JSON body shape, and field names. It does not execute scripts or retain
field values. It also reports a username/email plus password found together in one HTML
comment as a redacted `credential_exposure` finding. The report does not store those values
or attempt to use them. Findings include what was observed, what remains unvalidated, and
review guidance.

When response metadata explicitly identifies Express or Node, reasoning excludes the
PHP-specific type-juggling family. Unknown stacks do not trigger this filter. Nuclei defaults
to no Interactsh callbacks, critical/high/medium severity, a 10 requests/second rate limit
when run directly. The live pipeline applies its configured 20 requests/second scope cap,
a five-second per-request timeout, zero retries, and the targeted tag set
`sqli,ssrf,xxe,idor,bola,authz,cors,csrf,jwt,redirect,auth,bypass,exposure,ssti,upload`.
Tag and template counts vary by Nuclei release, so these settings do not promise a fixed
request count or complete coverage. `NUCLEI_FLAGS` accepts only those bounded controls and
validated severity/rate/timeout/retry
values. Arjun already runs with `--stable`; `ARJUN_TIMEOUT` defaults to 60 seconds;
`ARJUN_FLAGS` accepts only that option. `RECON_TIMEOUT` is a cap for the other
scanners, not a whole-run deadline;
a serial full scan can therefore run longer than 120 seconds. These limits reduce the
selected scanner workload but do not guarantee completion before the per-scanner cap.

`SKIP_RECON=true` now blocks the live CLI before preflight; unset it before a live run.
Empty and unknown scanner selections are rejected. Excluding Katana skips the entire
authenticated second pass. A separate Nuclei comparison requires explicit `--baseline`
and Nuclei in the scanner selection. Reports record its status as disabled, completed,
failed or skipped_backpressure. Live mode can still send many requests, so run it only against
an explicitly authorized target.

At the end of validation the CLI counts recorded HTTP responses, 429s, 5xx responses
(including 503s), and transport errors. These counts exclude external scanner traffic,
preflight and intermediate redirects. A recorded 429 or 503 cancels the optional
baseline comparison. This check runs after validation and cannot interrupt earlier traffic.

The scanner completion field covers the initial scanner stage. Disabled scanners are
excluded and empty outputs count as completed. Partial or unavailable runs keep their
observations but omit benchmark scores. Suite results list excluded case IDs and the
number scored. Older reports without scanner metadata remain scoreable with unknown
completion. Scanner completion alone cannot establish application health.

Report files are written privately and replaced atomically on success. Detailed JSON
can still contain secrets. Summary mode also suppresses the final curl listing.

For a shareable summary, add `--summary-only` to `--output summary.json`.
The summary file includes a run ID, elapsed time, settings, scanner artifact availability
and outcome counts. It omits the target URL, raw findings, steps, credentials and response
content. `--summary-only` also suppresses per-finding and per-hypothesis details in the
final terminal summary. `--verbose-report` prints that technical detail when summary-only
is not enabled. Other terminal logs, scanner artifacts and detailed exports can contain
sensitive material.

Reports use schema version 2. The confirmation rate counts confirmed hypotheses divided
by proposed hypotheses. To evaluate detection accuracy on a labelled fixture, pass
`--benchmark-labels labels.json`. Example label file:

    {"target":"http://fixture.local","labels":{"mass_assignment_to_admin":true,"jwt_forgery_to_admin":false}}

The URL must match the run. Mark each known-present family true and each known-absent family
false. Omit unknowns. Scoring treats a family as detected if any hypothesis for it was confirmed.
Each labelled family is scored once, including those with no proposal. Precision, recall and
false-positive rate apply only to those labels. Undefined rates and unavailable benchmark
scores are JSON null. The Nuclei baseline count comes from its separate run and is null if
the output is missing, malformed or the scan failed.

For an explicit HTTPS target, the initial connection check verifies the certificate.
A failed HTTPS check stops the run before scanner dispatch. The check makes one request,
does not follow redirects, and stops on an initial redirect to a different scheme, host,
or port. This guard applies to the initial check only. Each scanner handles its own
subsequent connections.

The complete pipeline has no `--offline` activation path. Use the live target
command for an authorized assessment; saved-evidence modules remain internal to
the research and test harnesses.

During a CTF, review a saved report without an answer key:

    .venv/bin/python -m benchmarking.review report.json

Each numbered row corresponds to one entry in the detailed report's
`hypotheses_proposed` list. The review shows the recorded status, number of HTTP
responses, last recorded confirmation assertion and recorded error categories.
A `[review]` marker means the saved evidence does not meet E2: the final confirmation
may not have passed, may lack a strong assertion, or may lack a distinct corroborating
response. A passing assertion means only that the configured check passed. Check the
original evidence and challenge objective before treating that outcome as a solve.
Summary-only exports display aggregate outcomes. The review reads local JSON only.

To review an existing ZAP **Traditional JSON Report** alongside a project report:

    .venv/bin/python -m benchmarking.review challenge-01.json --zap zap-report.json

For a standalone ZAP review, omit `challenge-01.json`. Each site is numbered in
file order. Each row shows the alert title, ZAP risk, ZAP confidence and reported
instance count. If the count is missing, the reader counts listed instances when
available. The two reports may cover different sites or times. Their results stay
separate, and ZAP alerts do not change the project's confirmation or benchmark counts.

To score an existing detailed JSON report offline:

    python -m benchmarking.evaluate report.json labels.json

This reads the saved hypothesis outcomes, including older detailed exports that contain
per-hypothesis statuses. It prints fresh scores without contacting the target or a model.

**Explain a saved result.** Add `--explain` to show which evidence entry supplied
the last assertion result and whether a connection or missing-input error was recorded.
The field paths use zero-based JSON array indices. Explanations use fixed rules and
do not send report content to a model.

    .venv/bin/python -m benchmarking.review data/benchmark_demo/mixed.json --explain

**Evaluate several challenges.** The bundled synthetic examples can be run immediately:

    .venv/bin/python -m benchmarking.evaluate --suite data/benchmark_demo/suite.json

For your own suite, use the same `cases` list with a unique `id`, a detailed `report`
and a `labels` file for each case. Paths are relative to the manifest. The evaluator
returns per-case scores and pooled scores. Each labelled family in each case counts
once. A family with no prediction still counts as missed when labelled present.
The demo has one true positive, one false positive, one false negative and one true
negative. Its 50% precision and recall are expected fixture results.

## 9. Repository structure

    main.py                    CLI and pipeline coordinator
    config/settings.py         Environment and chain configuration
    config/profiles.py         Generic and known-application conventions
    recon/                     Scanner wrappers and concurrent recon pipeline
    normalize/                 Scanner-output parsing and deduplication
    reasoning/                 LLM client, chain planning, and fallback workflows
    validation/                Stateful HTTP execution and JWT integration
    validation/adaptive.py     Stepwise execution, live observations, and repairs
    benchmarking/              Baseline scans and metric calculation
    data/raw/                  Raw scanner outputs for the current run
    data/seeded_targets/       Ground-truth notes for local challenge targets
    tests/                     Offline regression tests

## 10. Current limitations

The live CLI is an unattended, limited-scope pipeline. Its current confirmed
chain scope is two deterministic contracts, not the full catalogue or all web
vulnerability classes:

- a URL alone may not reveal the methods, input fields, response fields,
  account roles, or object ownership needed to bind a contract; an application
  profile and an OpenAPI/HAR route inventory can supply some of that context
- route reachability is only a discovery signal. The contracts abstain when a
  required operation or final-effect check cannot be grounded in observations
  and profile data
- scanner coverage is incomplete by design: Nuclei and Arjun do not provide
  reliable per-route completion, unavailable scanners and request limits reduce
  coverage, and route differences do not establish vulnerabilities
- fixtures exercise deterministic binding and validation on two application
  shapes, but do not establish scanner discovery accuracy across arbitrary
  targets
- individual scanner findings are not all given a separate active validation
  request; they can remain unvalidated when no chain contract applies
- the scope and kill switch block later requests, but a request already sent
  upstream may finish before the stop takes effect
- browser-only behavior such as stored XSS and WebSocket workflows remain
  outside the HTTP executor
- benchmark recall depends on target-specific ground truth

## 11. Further scope

The current layer mapping and claim boundaries are documented in
[`docs/CASCADE_ALIGNMENT.md`](docs/CASCADE_ALIGNMENT.md).

HAR and OpenAPI files can add passive route hints. HAR entries from a different
origin are ignored, and request values, cookies, authorization headers, and
bodies are not retained. Imported artifacts do not cause requests by
themselves. Exported reports template identifier-shaped HAR path segments when
matching route evidence is available. This reduces accidental disclosure, but
it cannot recognize every arbitrary secret value. For example:

    ./.venv/bin/python main.py http://127.0.0.1:3000 --profile juice-shop \
      --openapi api.yaml --har browser-traffic.har --output scan-report.json

### Better target understanding

- use captured HTML form fields and HAR/OpenAPI operations to improve contract
  binding
- support additional safe route and request-evidence import formats
- automatically discover and validate GraphQL schemas
- identify public and authenticated routes

### Stronger chain execution

- add more chain families only with explicit prerequisites, bindings, and
  final-effect checks
- add conditional workflow branches
- connect the concurrent-burst executor to a guided race workflow with a safe, explicit final-effect check
- support CSRF token refresh and session renewal
- extend multi-session IDOR coverage to more application-specific object and account workflows
- compare object state before and after a request
- add browser automation for JavaScript-dependent challenges
- add WebSocket request support

### Better reasoning

- use a persistent finding index across runs
- add local vulnerability knowledge packs
- improve advisory relationship proposals without letting them choose or build
  executable plans

### Better CTF workflow

- add doctor, recon, plan, run, replay, and report subcommands
- support pause and resume for long scans
- add Burp Suite and ZAP proxy support
- add configurable flag patterns and flag extraction
- store every request and response in a replayable trace
- add terminal filters for chains, flags, tokens, and errors

### Better measurement

- maintain a ground-truth manifest per challenge
- measure scanner time, model latency, request count, and token usage
- compare multiple reconnaissance configurations
- generate a reproducible report for every run

## 12. Testing status

The repository contains offline tests for normalization, scanner orchestration,
deterministic chain binding, request budgets, variable extraction, request
assertions, authentication context, isolated sessions, unresolved dependencies,
and target profiles.

Run them with:

    pytest -q

The tests verify backend logic without requiring a live target. End-to-end results still depend on the selected target, installed scanners, model provider, and target-specific ground truth.

## 13. Project status

See [Evidence and confidence review](QUALITY.md) for phases 6 and 8, including private summaries, reviewer grades and comparisons between saved reports.

The current project provides a modular pipeline for reconnaissance, finding
normalization, deterministic binding for two chain contracts, stateful HTTP
validation, advisory finding relationships, and report generation.

The live pipeline connects observed routes and operations to bounded contract
checks. It carries extracted values between requests, records evidence from
each step, and distinguishes an incomplete or failed probe from a chain whose
final effect check passed.

### Profile-free live candidate evaluation

The evaluation runner preserves Katana JSONL, normalizes scanner findings, and
freezes profile-independent passive candidate output before it loads the
application profile. It then scores candidates against pre-existing ground
truth, reports exact abstentions separately from misses, and assesses later
profile binding. It sends no validation requests.

The first controlled run retained all three labelled routes and required form
fields, with 0 candidates and 1 explicit abstention. The nested field
`membership.access` survives normalization but is not recognized by the current
candidate heuristic. This identifies a discovery-stage limitation on the
fixture. The report keeps its partial method-specific dispatch coverage and
remaining stage limits visible.

Start the existing loopback fixture in one terminal

    python fixtures/phase12/membership_access_mass_assignment.py --port 8787

Run the evaluator in another terminal with a new output directory

    python benchmarking/live_candidate_discovery_eval.py \
      --target http://127.0.0.1:8787 \
      --ground-truth data/live_candidate_discovery_v1/membership_access_ground_truth.json \
      --profile fixtures/phase12/membership-access-mass-assignment-profile.yaml \
      --output-dir "data/live_candidate_discovery_v1/runs/repeat-$(date +%s)"

The saved assessment separates passive route and form evidence from
method-specific scanner dispatches. A full walkthrough and the first run's
limitations are in the linked evaluation report above.


### Approve a referrer-policy check after scanning

Run `exploit-chain scan "$APP_URL" --seconds 90 --validate-referrer -o review.json` and perform the normal browser action. After reviewing the observations, enter the exact scanner and browser evidence IDs shown at the approval prompt, or press Enter to skip. In the new browser window, repeat the same action after “Control ready” appears. Each browser session has its own time limit.

This check compares a successful cross-origin GET carrying the initiating origin in its Referer with the same GET after adding a no-referrer meta element to the initiating document in a fresh browser session. The report’s `validation` entries contain approval, evidence IDs, before and after observations, and changes in Referer presence, Origin, and HTTP status. Navigation away from the controlled document, a missing response, or a different Origin or status can make the comparison inconclusive. Use a visible browser for actions that need clicks. The original scanner finding and human review remain available alongside the comparison.

### Retrospective dependency review with Groq

Use `exploit-chain dependency-review packet.json --query "shared retrieval query" -o review.json` for a saved historical case. The input JSON has exactly three text fields. F1 and F2 describe the two findings and E1 contains the incident observation. Keep conclusions and scoring labels outside the packet. TF-IDF ranks all three records and the command sends them to Groq's openai/gpt-oss-20b. The report includes the ranking, the supplied evidence, an exact E1 excerpt, and the model's explanation and decision for human review. This command ends after saving the review.

Use `exploit-chain scan "$APP_URL" --page-review --seconds 90 -o reports/scans/pages.json` to review the pages visited during this scan. The private report records completed same-origin main-frame document paths (query strings omitted) and HTTP status. For HTML responses up to 1 MB it counts elements, links, forms, inputs, and data attributes in the received markup. Groq receives the page IDs, status and counts. Its hypotheses and human review questions appear in `page_review`. Missing structure is recorded as null. A model failure leaves the page evidence available.

Page review also inventories HTML attribute names in the original document. Add repeatable `--page-attribute NAME` options to store selected attributes' element names and values in the local page record. Groq receives the attribute-name inventory alongside the counts. Attribute values stay in the local report.

For retrospective incident triage during a live scan, add `--dependency-records packet.json`. Supply three distinct text excerpts keyed by F1, F2 and E1. Each must appear as a full visible line (6–512 characters) on a visited same-origin page. When all three are observed, the CLI sends those operator-selected excerpts to Groq and records the quoted event evidence, ranking, decision and observed route IDs under `dependency_review`. A flag requests human review. The scan does not infer a second finding from a single page hypothesis.

## Unified evidence inventory

Run from the project root with the virtual environment activated. Use a new output filename.

    exploit-chain bundle scanner.json browser.json -o reports/scans/inventory.json

This accepts one or more saved same-origin detailed scanner reports, scan reports or browser captures. For a current browser session, add the repeatable option `--include-report scanner.json` to `scan`. The private output then includes `evidence_bundle`. Imported records stay local. The CLI rejects a different origin before capture. Both commands also accept repeatable raw report options. Nuclei and Katana use JSON Lines, ffuf uses JSON with a results array, and Arjun uses JSON URL mappings or record arrays.

    exploit-chain bundle browser.json \
      --nuclei-report nuclei.jsonl --ffuf-report ffuf.json \
      --arjun-report arjun.json --katana-report katana.jsonl \
      -o reports/scans/combined.json

For current browser capture, replace `bundle browser.json` with `scan "$APP_URL"`. These options read saved files locally. Sources record the input digest and skipped count. A different origin stops import. Entries without a usable HTTP(S) URL or normalized finding are skipped. Raw locations use one-based JSONL lines and zero-based JSON indices or mapping entry numbers. Counts represent evidence records, including distinct repeated observations.

See the [architecture audit and schema](reports/cli-architecture-audit.md) and [saved Swagger example](reports/scans/swagger-evidence-inventory.json).

## Search and summarize a saved evidence inventory

    exploit-chain retrieve reports/scans/swagger-raw-evidence-v1.json \
      --query "cross origin request referrer policy" --limit 5 --groq \
      -o reports/scans/my-retrieval.json

Pass either a bundle or a scan containing evidence_bundle. TF-IDF cosine ranks the inventory's metadata and excludes zero scores. Each result records its source, location and per-term score contributions. Omit --groq for local ranking only. With --groq, the CLI sends the question, corpus size and selected metadata strings to the model. A provider or citation error preserves the ranking and exits with status 1. Citations identify the retrieved subset. A score measures text similarity, not confidence or causal support.

Choose `--method tfidf` (default), `bm25`, `semantic` or `hybrid` with retrieve. For semantic and hybrid use `python -m pip install -e '.[semantic]'`. Model2Vec loads minishlab/potion-base-8M locally from the environment's models/potion-base-8M directory or downloads it on demand. The Swagger experiment used revision bf8b056651a2c21b8d2565580b8569da283cab23. Hybrid sums reciprocal ranks with offset 60 from positive BM25 and embedding cosine matches. Scores are method-specific. Reproduce the [Swagger comparison](research/experiments/swagger-retrieval/results.json) with `python -m research.experiments.swagger-retrieval.compare` from the project root. The first eight labeled queries use inventory wording and the last eight use paraphrases.

### Structured evidence assessment

    exploit-chain retrieve reports/scans/swagger-raw-evidence-v1.json \
      --assess --query "cross origin request referrer policy" \
      -o reports/scans/manual-assessment.json

The --assess option enables Groq with hybrid retrieval by default. It sends the query and selected metadata strings, and saves up to three assessments with citations, observations, hypotheses, missing evidence, alternative interpretations and reviewer questions. Record IDs and source locations are in hits. The CLI checks citation membership. Model statements still require human review. Mixed scanner/browser citations receive an abstention because this metadata representation lacks a shared response identifier. The original model decision is retained.

### Human review of saved assessments

    exploit-chain review reports/scans/swagger-phase4-reviewed.json \
      --reviewer reviewer-1 -o reports/scans/my-swagger-review.json

Review the cited records and model explanation, then choose accept, reject, correct (requires replacement text), or defer. Enter defaults to defer. Reasons are optional. The command works locally. Acceptance records agreement with the hypothesis and never initiates validation.

Each new private report retains the input assessments and hits, appends a timestamped entry to `review_rounds` with the input SHA-256 and reviewer label, and updates `review_counts`. Decisions reference the original assessment by JSON pointer. Supply the reviewed report as input with a new output filename to revisit deferred or pending items. Ctrl-C or EOF at a prompt saves completed decisions and returns a nonzero exit status.

### Phase 6 evaluation dataset

The [historical incident evaluation set](research/evaluation/v1/README.md) contains six paired cases with opaque IDs. The packet runner and local scorer are separate so expected decisions stay outside model input.

### Generalization audit and inventory v2

See the [Phase 8–9 audit and field dictionary](reports/phase8-9-audit.md) and [development freeze](research/evaluation/v1/development-freeze.json). New local bundles use schema version 2. Retrieval also accepts version 1. Missing confidence and collection time remain unknown. The 12 previously reviewed packets are development cases.

### Phase 10 — Independent retrieval evaluation

See the [offline Cranfield protocol](research/evaluation/phase10/README.md) and [per-query results](research/evaluation/phase10/results.json). This evaluates the four retrieval methods on an external collection with published judgments. It uses no Groq requests.

### One-command passive privacy review

With the project environment active, run `exploit-chain assess` and enter the app URL at the prompt. Use Google Chrome, the Playwright evidence extra, and the local semantic model under `.venv/models/potion-base-8M`. The default assessment uses the configured GROQ_API_KEY.

Browse in the new tab for up to 90 seconds or close it early. Use the final app URL if the initial navigation redirects to a different origin. The observer counts browser request categories while the tab is on the supplied origin. Different origins can belong to one company. A request alone does not establish delivery, tracking or a policy violation. Capture is limited to the monitored tab and may miss activity such as service worker requests.

Hybrid retrieval ranks up to ten categories. Groq receives a fixed privacy question, ranked categories, citation IDs, response presence, Set-Cookie presence and fixed policy comparison labels. No URLs, counts, headers, cookies, page text or request bodies are sent to the model. Review each returned assessment with a, r, c or d. Enter defers. Decisions never trigger validation.

Reports are private JSON files in `reports/assess/`. Use `--seconds 30` for a shorter session, `-o FILE` for a new path, or `--local-only` to skip Groq and review. On a provider error the process exits nonzero and saves local results. Interrupted decisions can be resumed with `exploit-chain review REPORT -o NEW_FILE`. The project’s separate historical benchmarks do not run during assessment.

#### Optional category policy and graph

Use `exploit-chain assess --policy reports/assess/privacy-demo/policy.json` to try the sample rules. Replace them with your own expectations for real reviews. Keys have the form same_origin_document_request or other_origin_image_request. Optional boolean expected indicates whether that category is expected. Setting allow_set_cookie to false disallows attempts to set cookies in that category. Unlisted categories have no rule. Unobserved rules remain unevaluated.

The private JSON report includes an evidence_graph and a sibling .graph.md Mermaid diagram. Hybrid ranking uses category text. The CLI attaches response and policy summaries to selected hits before Groq review. Each category aggregates multiple requests and potentially multiple operators. An observed Set-Cookie header does not prove storage. These checks do not assess legal compliance, security headers or vulnerabilities. The graph records model citations, not causal links or reviewer approval.

### Repeated human case review

See the [review architecture and sample case](research/review/README.md) for reviewing individual findings and supplied hypotheses offline.

### Interactive privacy findings and comparisons

Run `exploit-chain assess`, enter your URL and browse. The ranked category summaries go to Groq. Review each F finding first, then optional H comparisons. The CLI checks cited categories and eligibility, while the reviewer checks the model's wording. It allows comparisons of Set-Cookie presence for the same resource type across origin categories, or a supplied cookie rule explicitly conflicting with an observed attempt. Findings remain available without a comparison. These are aggregate observations. Absence of Set-Cookie cannot rule out cookie use.

Resume with `exploit-chain review reports/assess/privacy-demo/interactive.json -o reports/assess/privacy-demo/round1.json` for the demo, or substitute your own paths. Use a fresh output path each time. The graph represents original model proposals. Review decisions are under review_summary and review_rounds in the JSON.

### Historical incident review

[Recovery comparison and reproduction instructions](research/evaluation/recovery/README.md). Use `exploit-chain review reports/recovery/9bd3.checked.json -o reports/recovery/reviewer.json` to adjudicate the findings and proposed relationship. The live privacy mode checks differences in known observation states or explicit policy mismatches. Only captured fields are available. The retrospective mode uses supplied records independently of the browser.
# Offline scanner graph and candidate chains

## Relationship to prior work

This project adopts the capability and precondition vocabulary from classical
planning and prior security work, especially STRIPS, MulVAL, ChainAgent and
TAILOR. Its contribution is the evidence-grounded relationship methodology,
including the four-variant protocol and the negative findings it revealed.
The current offline graph uses deterministic rules over saved scanner findings
and forward traversal to a selected objective; it does not implement
ChainAgent's backward search or TAILOR's state preparation. Sources and the
borrowing map are in [CITATIONS.md](CITATIONS.md).

This project’s contribution is the evidence-grounded layer around candidate
chains. It defines typed findings and relationships, records minimum support
for each relationship, validates exact evidence citations, preserves source
hashes and model attempts, requires human review, and reports failure modes
such as incomplete-bridge over-claims and citation non-compliance. Scanner
overlap produces `co_occurs` or `hypothesis`; a chain stays `candidate` until
each edge has an evidence span and human review. The repository does not claim
to invent the capability/precondition paradigm or to reproduce prior-work
results.

Saved Nuclei, ffuf, Arjun and Katana exports can be combined without sending
their contents to an LLM or probing a target:

```bash
exploit-chain chain build \
  --nuclei-report report/nuclei.jsonl \
  --katana-report report/katana.jsonl \
  --ffuf-report report/ffuf.json \
  --arjun-report report/arjun.json \
  --progression-rules config/graph-rules.json \
  -o reports/findings-graph.json

exploit-chain chain propose \
  --graph reports/findings-graph.json \
  --objective security-impact \
  --goal-capability config/goal-capability.json \
  --edge-weights config/graph-ranking.json \
  --max-depth 3 \
  --limit 100 \
  -o reports/candidate-chains.json
```

The optional progression rules file is a JSON list of five-field rules such as
`[["configuration", "authz", "candidate_review_link", "config_to_authz", false]]`.
The optional goal file is a capability object such as
`{"object_type": "admin_access", "identity": "actor", "name": "approved"}`.
The optional edge-weights file maps relationship types to relative strengths
from zero to one. The proposer ranks by the weakest supported hop and saves up
to the requested limit. Scores are ranking priors, not probabilities.
Both controls change offline candidate construction only. The built-in rules
and class goal apply when the files are omitted.

The graph contains normalized finding nodes and deterministic edges. Shared
assets and parameters are labelled `co_occurs`. Credential-handoff and
precondition edges are labelled `hypothesis`. A proposed path is always marked
`candidate` and lists an E1 evidence requirement for every edge. The command
never labels a scanner relationship `enables`, runs a probe, or performs active
validation. Use the existing packet assessment and human-review workflow only
after a real evidence span has been collected for a particular edge.

Candidate paths include a relative ranking score and a per-hop explanation.
The default weights favor exact annotated capability matches, then shared
parameters, shared assets, and class progressions. These are configurable
ranking priors and are not calibrated probabilities. The saved 290-finding
Juice Shop report produced 2,844 paths, of which the command saved 100. All
100 scored 0.35 because the report has no reviewed capability annotations and
the returned paths include class-progression edges. See the
[ranking measurement](/Users/vaishnavikomanduri/Desktop/web-chain-tool/docs/graph-build-measurement.md)
for the limits of this result.

The separate [Basket IDOR positive-control fixture](/Users/vaishnavikomanduri/Desktop/web-chain-tool/research/chain-recovery/basket-idor-e1-fixture.json)
replays the saved E1 validation evidence through reviewed finding annotations.
It recovered one five-component path at rank 1. The annotations were authored
after the E1 outcome was known, and the fixture has no negative examples.

The adapters accept the existing JSONL/JSON formats used by the repository and
preserve the scanner, rule, matcher, severity, asset and bounded response
context in each finding. A saved run on the Swagger fixture produced 13
findings and 45 structural/candidate edges with zero complete paths. That is a
valid result: the graph had no evidence-backed objective path to propose.

The first saved real-scan case is recorded in
`reports/chain-demo/saved-scan-result.json`. It normalized 120 findings from
Nuclei, Katana and ffuf. After the URL-discovery classification fix, it contains
120 configuration findings, with no exposure, authentication, authorization or
session findings. It produced 0 starts, 0 goals, 3 shared-asset edges, no
hypothesis edges and no candidate chains. This
demonstrates the real-export path and records a fixture-composition negative.

The current deterministic rules do not create a relationship edge for every
configuration finding. For example, a CORS configuration finding will not by
itself create a candidate edge to an authentication or session finding. That
rule must be added and tested against a real mixed-class fixture before such a
chain is expected from the graph.

## Live in-memory planner

Live runs also build a bounded PDDL-style planner in memory after normalization.
It records every finding as an observation predicate, but only an explicit E2
or equivalent verified finding may add an action-enabling predicate. A route
label such as `authn` therefore becomes `authn_surface`, not `authn_weak`.
This prevents a discovered login form (or a partial failed probe) from being
treated as an authentication weakness.

The closed action library is:

| Action | Preconditions | Effect |
|---|---|---|
| `handoff_credential` | confirmed `exposed_secret` | `credential` (consumes the exposure) |
| `bypass_authn` | `credential` or confirmed `authn_weak` | `authenticated` |
| `bypass_authz` | `authenticated` + confirmed `authz_weak` | `admin_access` |
| `hijack_session` | `authenticated` + confirmed `session_weak` | `admin_access`, `session_hijack` |
| `exploit_injection` | confirmed `injectable` | `code_execution` |
| `exploit_client_policy` | `authenticated` + confirmed `client_policy_weak` | `admin_access` |
| `exfiltrate_data` | `authenticated` + confirmed `dataflow_weak` | `data_exposed` |

The client-policy-to-admin transition is an explicit, hand-defined hypothesis
(for example, a permissive cross-origin policy may expose an administrative
workflow); it is not a claim about every client-policy finding. Plans are
always labelled `candidate`, carry `semantics=hand_defined_taxonomy_v2`, and
have no HTTP steps. The CLI and JSON report compare host-scoped graph and
planner class-pattern candidates; neither planner output nor that comparison
is validation evidence. A `pddl_only` single-finding impact can reflect the
planner's state-transition representation rather than a new verified chain,
while `graph_only` shared-asset/co-occurrence paths may simply be outside the
closed action library.

The observation/confirmation split is deliberate: `authn_surface`,
`authz_surface`, `session_attribute`, `exposed_resource`, and `input_surface`
describe what the scan saw. Their `*_weak`, `exposed_secret`, `injectable`,
and related action predicates are added only when the finding carries an E2 or
equivalent explicit verification attestation. The planner remains advisory and
does not turn E0/E1 or `partial` results into exploit preconditions.

The planner's goal vocabulary also includes `code_execution`, which has no
graph goal-class equivalent. Therefore an injection-only finding may produce a
single-finding `injection → code_execution` planner plan while the graph emits
no chain; that is a semantic addition, not evidence that the graph failed.
Likewise, graph `injection → authn/authz` edges are structural hypotheses,
whereas the planner's `exploit_injection` action models the specific
injection-to-code-execution mechanism. Non-overlap on injection signatures
reflects that modelling choice, not a capability verdict.

Planner objectives use the same goal vocabulary as the graph: `admin-access`
accepts `admin_access` or `session_hijack`, `data-access` accepts
`data_exposed` or `session_hijack`, and `security-impact` accepts all of those
plus `code_execution`.

Authentication findings now produce a candidate precondition edge to an
authorization finding on the same host. URL discovery findings remain
`configuration` unless their evidence explicitly indicates a secret or other
sensitive exposure. This prevents ffuf/Katana endpoint discovery from inflating
the `exposure` class. Injection findings can also produce host-scoped candidate
precondition edges to authentication or authorization findings. These edges
remain hypotheses and require edge-specific evidence review.

The classifier does not treat a form field named `password` as a disclosed
password. Login-form discoveries remain authentication/configuration surfaces;
`exposure` is reserved for concrete `token_leak`/`credential_exposure` records
or an explicit secret-bearing signal. This keeps exposure counts and planner
inputs aligned with what the response actually establishes.

The historical local fixture produced two `authn → authz` candidates from
scanner-supplied labels, both marked `candidate` with `hypothesis` edges and
`verification_required`. An [audit](reports/chain-demo/local-fixture-audit.json)
found that a 403 response and a login route had been labelled as weaknesses
without evidence of a bypass. The fixture templates and ffuf status
classification are corrected; this fixture now serves as a negative control,
not a ground-truth chain demonstration. The corrected
[offline reconstruction](reports/chain-demo/local-fixture-corrected-offline.json)
has zero candidate paths.

The graph report includes edge-type, finding-class, start-node and goal-node
diagnostics. Structural `co_occurs` edges are traversed in both directions for
path discovery. A candidate becomes eligible for `packet-assess` only when an
edge-specific E1 span exists in a saved scanner or browser request/response
record. Human review is required before that edge can be accepted. A graph
candidate without such a span remains unverified and is never counted as a
confirmed chain.

Capability annotations use exact `(object_type, identity, name)` matches. The
current goal filter remains finding-class based, and the limitation is recorded
in [docs/capability-vocabulary.md](docs/capability-vocabulary.md) before the
first known-chain annotation.

### Offline E1 extraction and plan artifacts

After building a graph and proposing candidate chains, extract only bounded
spans from saved scanner responses:

```bash
exploit-chain e1-extract \
  --graph reports/findings-graph.json \
  --chains reports/candidate-chains.json \
  --nuclei-report report/nuclei.jsonl \
  --katana-report report/katana.jsonl \
  -o reports/e1-packets.json
```

Missing response material is recorded as `e1_unavailable`; the extractor does
not infer support. Extraction is currently chain-scoped: `--chains` is the
explicit set of proposed paths to assess, so hypothesis edges not present in a
proposed chain are not packetized by this command. With no scanner-report flags,
every chain edge normally becomes `e1_unavailable` and no assessable packet is
written. After a human has recorded accepted positive decisions on
every edge, create a review-gated plan artifact:

```bash
exploit-chain chain-to-plan \
  --graph reports/findings-graph.json \
  --chains reports/reviewed-chains.json \
  --reviews reports/packet-reviews/ \
  --packets reports/e1-packet-records/ \
  --chain-id C-001 \
  -o reports/C-001-plan.json
```

The plan is marked `plan_pending_execution_approval` and contains
`execution.approved: false` and `execution.executed: false`. These commands are
offline bridges; they do not scan, execute requests, or replace per-edge human
adjudication.

`e1-extract` applies the same bounded-response fallback to capability-transfer,
class-based, injection, session and credential-handoff edges. It records the
edge type in provenance; a missing saved response remains `e1_unavailable` for
every edge type. `chain-to-plan` matches review reports to the edge's F1/F2
finding text, requires the report's accepted positive decision, and stores an
`audit_sha256` over the reviewed edges, steps and final effect.
Pass the extractor's `packet_id` to `packet-assess --packet-id ID`, and pass
the packet directory to `chain-to-plan --packets DIR`, to bind each review to
the current packet hash. Text matching is retained only as a compatibility
fallback for older reports that have no packet ID.

The blocked path is an intended terminal outcome, not a silent failure:

```text
e1-extract
  ├─ e1_available → packet-assess --packet-id → human review → chain-to-plan
  └─ e1_unavailable → chain blocked at this edge; record the blocked result
```

Packets created outside `e1-extract` must carry an explicit `packet_id` field,
or the ID must be supplied with `packet-assess --packet-id YOUR-ID`, before
their reviews can bind to a chain edge.

For live browser review, `--receiver-log RECEIVER.jsonl` compares observed
browser requests with a trusted receiver-side JSONL log. Each receiver record
must contain `request_id`, `method`, `url`, and nullable `referer`. The report
labels each comparison `exact_match`, `mismatch`, `unverified`, or an
unavailable/partial-log status; this corroborates receiver-side receipt but
does not by itself establish an exploit or intended data use.
Here, `referer: null` means the receiver explicitly recorded no Referer header:
it is comparable and matches a browser observation with no Referer. A browser
Referer paired with receiver `null` is a meaningful mismatch; a missing or
unmatched receiver record remains `unverified`.

### Current live-validation artifact status

Two live runs were attempted against the `chatelaine:35540` challenge
instance. The first is superseded because its validation routes were resolved
as `/login/login` before origin-relative route normalization was fixed. The
second is recorded as `NA` / `not_assessable` because the instance expired and
produced zero HTTP responses. Neither artifact is a citable complete v2 live
validation run. A fresh challenge instance is required for that artifact; the
v2 semantics, exposure-classification fix, and transport-state distinction are
covered by the passing unit suite, while the route behavior was validated by
the earlier `/login` response evidence.
