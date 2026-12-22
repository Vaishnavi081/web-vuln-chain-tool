# Automated Web Exploit Chain Discovery Tool

The current research contribution is the
[evidence-grounded relationship methodology](docs/contribution-statement.md):
typed findings, a four-variant packet protocol, citation validation, human
review and an offline candidate graph. The graph reports hypotheses and does
not verify a chain. The repository also retains an earlier live research
pipeline and its [Stage I report](reports/report_contents/PROJECT_REPORT.md);
their validation claims describe that separate workflow.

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

Run examples from the project root. Use a fresh filename under `reports/scans/` with `-o` to keep new reports in the same place. Historical runs retain their original evidence and filenames. Some replay scripts also require the original external capture files.

## Current CLI wrapper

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

This tool automates that process. It discovers the target's attack surface, organizes scanner output, asks a reasoning model to suggest possible multi-step paths, and executes the suggested requests against the supplied target. A chain can retain the pipeline status `confirmed` when its final-effect assertion passes once; the separate evidence grade requires explicit corroboration before it is called independently verified (`E2`).

The default workflow is designed for arbitrary CTF targets and authorized security labs. Juice Shop is supported through an optional compatibility profile for reproducible demonstrations.

## 2. What the tool can do now

The current version can:

- accept a target URL from the command line or environment configuration
- check that the target is reachable
- run a lightweight scanner set serially by default, with the full scanner set available explicitly
- discover hidden paths, crawled URLs, JavaScript routes, and parameters
- read Nuclei, ffuf, Katana, and Arjun output
- convert different scanner formats into one common finding format
- remove duplicate findings
- classify every observation with a conservative `primary_class` taxonomy and stable finding ID
- attach “what this establishes,” “what it does not establish,” related families, and bounded manual next steps
- identify chain families supported by discovered evidence
- use an LLM to propose ordered HTTP request steps
- use a local Ollama model or supported cloud providers
- use TF-IDF retrieval to send only relevant findings to the model
- substitute values extracted from earlier responses into later requests
- extract JSON values, response headers, cookies, and regular-expression matches
- send JSON, form-encoded, and raw request bodies
- preserve cookies inside a validation session
- test status, body text, regular expressions, JSON paths, and headers
- create JWT candidates locally for supported token workflows
- retry a curated fallback workflow when the model workflow fails
- run a second authenticated crawl after selecting one complete session
- export findings, hypotheses, evidence, metrics, and curl-style examples
- report confirmed, observed, suspected, failed, and inconclusive outcomes
- execute workflows step by step through the adaptive executor
- add live response observations back into the next reasoning pass
- extract same-origin form actions, links, scripts, and stylesheets from successful HTML responses as reviewable endpoint findings (without submitting or crawling them automatically)
- recognize flag-shaped values such as `picoCTF{...}` as a marker while ignoring ordinary prose that merely says "flag"
- use deterministic fallback workflows without an LLM when requested
- automatically approve eligible, structurally complete Tier A search candidates under the current policy and active target scope, with a scope check before each request
- retain cited portions of partially cited candidates for review while keeping them out of Tier A, accept valid siblings independently, and replay saved candidate responses offline ([guide](docs/candidate-response-replay.md))
- capture reviewed Tier A response projections and replay them through the validator with an exclusive no-network response source ([guide](docs/saved-response-replay.md))
- coordinate saved evidence through candidate generation, Tier A preflight, and optional scoped validation with [`run_lifecycle`](docs/run-lifecycle.md)
- request one bounded model-generated repair after local repair fails
- recognize multipart upload forms and run a benign canary upload validation; upload acceptance is reported as observed evidence, not proof of server-side execution
- promote verified intermediate effects from an otherwise incomplete workflow to `partial_finding` records instead of hiding them under a failed chain
- report finding-class counts and conservative `coverage_gaps` so an empty class is visible as untested rather than silently absent

## 3. Main idea in one example

### One-command live run

The complete live pipeline is activated by entering only the target URL:

    exploit-chain https://authorized-target.example

The positional URL selects the live pipeline. With only that argument, the CLI
discovers every supported scanner binary in `PATH`, enables RAG, uses hybrid LLM
reasoning, and enables adaptive validation. The command runs reconnaissance,
normalization, RAG retrieval, LLM chain hypothesis generation, finding-first
proposals, automated in-scope preflight, bounded validation, evidence grading,
and the final terminal summary. Missing scanner binaries are shown as
unavailable. Add explicit flags when you want a partial or deterministic run.

The current live pipeline has no per-chain, per-request, or final human-review
prompts. `-y` still acknowledges authorization for the target. A plan proceeds
when it has executable bounded steps and every route passes the active scope
preflight. Each request is checked again against the active scope and kill
switch immediately before execution. Search-generated candidates continue to
need the existing Tier A structural checks for automatic execution. Candidates
below Tier A or those that fail readiness checks are held or left unrun, and
reported without requests. The machine's evidence grade remains the result,
and no human judgment is recorded or inferred.

The terminal summary is the primary user-facing result. It always keeps
standalone findings visible even when no chain is proposed or no chain is
confirmed. Each finding includes plain-language meaning, what remains
unvalidated, and a bounded replay/comparison recipe. Each chain hypothesis
includes its retrieved RAG finding IDs, observed step results, and copy/paste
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

Adaptive and batch validation execute each plan automatically after the plan
passes its in-scope preflight. Each step, fallback, alternative, or repaired
step receives another scope and action-bounds check immediately before it can
run. Search-generated recipes below the Tier A gate are held and do not
execute. The JSON report records automated gate decisions separately from
machine validation results. No reviewer decision is claimed, and the system
does not treat a proposal or confidence score as proof.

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

The reasoning stage may suggest this sequence:

    1. Send a login request.
    2. Extract the returned session token.
    3. Place the token in the next request.
    4. Request another user's object.
    5. Check whether the response contains the expected data.

The validator performs the requests in order. It does not assume that the chain works because the endpoints exist. Each request must satisfy its assertions, and the final step must contain an explicit confirmation check.

## 4. Complete backend flow

    Target URL
        ↓
    Reconnaissance
        ↓
    Normalization and deduplication
        ↓
    Chain selection
        ↓
    LLM reasoning, fallback planning, and search-candidate generation
        ↓
    Automated scope and action preflight
      ├─ ordinary family hypotheses → scope-checked automatic validation
      ├─ eligible Tier A search candidates → current-policy and active-scope preflight
      │                                    → automatic approval with per-step checks
      └─ other search candidates → held, reported, and not executed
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
default to reduce overlapping request bursts. `--aggressive` selects Katana, FFUF,
Nuclei, and Arjun; `--scanners` lets you choose an exact set. Scanner outputs are
stored in a run-specific directory under `data/raw/`, so separate runs do not
overwrite one another. `RECON_CONCURRENCY` defaults to `1`; increasing it opts
back into parallel scanner traffic. Scanner statuses include completed, empty,
unavailable, failed, timed_out, missing_output, skipped_no_query_params, disabled, or not_run. Timed-out
outputs are excluded from normalization. Katana, FFUF, and Nuclei begin at the
supplied base URL; discovered paths are not fed into those later scanner stages.
When Arjun is selected, it runs after the other scanners and only when a
query-parameterized URL is present in the target or their output. It uses the
first such URL; otherwise its status is `skipped_no_query_params`.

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

For ffuf, three or more distinct HTML HTTP 200 paths with the same response length, word count, and line count are grouped as a suspected SPA fallback. The grouped paths are omitted from endpoint reasoning and planning, and validation skips an exact matching path with a failed `spa_fallback_route` observation. This signature is a conservative body-free heuristic; the report retains the route list and signature for review.

Chain outcome summaries do not count a successful status-only response from a static asset as partial evidence. A meaningful intermediate result on an application route can still be reported as partial while final impact remains unconfirmed.

### 4.4 Chain selection

The project contains chain definitions for common CTF patterns. Examples include authentication bypass followed by IDOR, JWT weakness followed by privilege escalation, mass assignment followed by admin access, path traversal followed by secret disclosure, SSRF followed by internal service access, CORS weakness followed by authenticated data exposure, open redirect followed by authentication data theft, account modification through IDOR, SSTI probing, PHP type confusion, insecure deserialization probing, race-condition probing, GraphQL introspection followed by BOLA, and prototype pollution followed by privilege escalation.

For a generic target, the tool checks findings for supporting signals before asking the model to reason about a chain. A target with no GraphQL evidence does not cause a GraphQL chain to be generated. This reduces irrelevant requests and model calls.

PHP-named chain families are suppressed when recorded response technology or known Juice Shop API routes identify a non-PHP stack. LLM plans and repairs are restricted to paths found by reconnaissance or explicitly declared by the selected profile; a path from neither source is rejected.

The chain list is configurable in config/settings.py.

### 4.5 Reasoning stage

The reasoning module receives the selected findings and a chain description. It asks the model to return a structured plan containing a confidence value, an explanation, ordered request steps, methods and paths, headers and bodies, expected response conditions, and extraction rules for values needed later.

The model is instructed to use paths found during reconnaissance. The tool sanitizes the response before execution and keeps a curated fallback workflow for each supported chain family. Deterministic fallbacks are execution-gated: a fallback is not run unless every HTTP route in that plan is bound to a route observed in the current run. This prevents example paths from becoming challenge-specific probing.

The confidence value controls which plan is tried first. A high-confidence model plan is tried before the fallback. A lower-confidence plan keeps the fallback as the primary attempt while retaining the model plan as a backup.

When RAG mode is enabled, findings are converted into in-memory TF-IDF vectors. The
most relevant findings are selected separately for each chain definition and sent to
the model. A separate tag-and-text retrieval selects a few cited OWASP guidance
records from a small local catalog. Both retrieval results are recorded on the
hypothesis and shown in the CLI. The live pipeline does not use a persistent
embedding database; the finding index is rebuilt from the current run's findings.

    exploit-chain http://challenge.local:8000 --rag -y

The adaptive executor is enabled by default. It executes one in-scope request
step, records the response, updates the live finding set, and asks the model to
continue the plan or stop after the observation. This ReAct decision is limited
to three decisions per hypothesis. It cannot add or rewrite requests. The
existing bounded repair path may propose a replacement after a failure, and the
automated scope and action preflight runs before that replacement can execute.
Use fallback mode when you want deterministic planning without model calls:

    exploit-chain http://challenge.local:8000 --reasoning-mode fallback -y

Use --no-adaptive to run the batch validator for comparison.

After a successful authentication path, the optional authenticated second pass
gets its own plan and step preflights. Each request is checked as it runs.

The LLM's continue-or-stop decision is limited to already preflighted steps.
Whether it catches ambiguous or contradictory responses better than a
deterministic assertion rule is an open empirical question. The benchmark phase
will compare both under the same evidence and request budget.

Use `--continuation-policy deterministic` to continue after a successful step
only when at least one assertion ran and all recorded assertions passed; missing
or ambiguous assertions stop continuation. Failed steps still follow the
existing bounded repair logic. Both options use the adaptive executor;
the model's separate repair path has its own control.
LLM generation, repair, and continuation can be controlled independently with
`--use-llm-generation`, `--use-llm-repair`, and `--use-llm-continuation`
(or their `--no-use-llm-*` counterparts). Each defaults according to the
reasoning mode. For example, fallback generation with LLM continuation uses
`--reasoning-mode fallback --use-llm-continuation`. If LLM continuation is
selected but disabled, the CLI warns: successful steps proceed without a
continuation decision. The report records the effective controls and warning.

The LLM sees assertion names, pass/fail results and strengths, response status,
error category, route, reference count and variable names. It does not receive
the full response body or raw response headers for its continuation decision.
The deterministic rule accepts passing weak assertions; the LLM may choose
differently. A comparison measures decisions with this bounded information.
The reports record the selected policy and continuation decisions. A fair
comparison also requires matched proposals, initial state, reviewer decisions,
and request budgets; choosing the flag alone does not establish these.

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

Multipart forms with a file input activate the `file_upload_to_rce` family. Its
automatic probe sends only a harmless text canary through the discovered field.
It never uploads a shell, attempts command execution, or labels acceptance as
RCE; an execution workflow requires separate authorization and an exact final
assertion.

Human approval covers this bounded upload action as a whole. The prompt shows
the upload path, each configured filename and media type, and the request
budget: at most one POST per variant plus up to four same-scope retrieval GETs
per accepted variant, stopping early if the marker appears. A path disclosed
by a POST response is not known in advance; it is scope-checked and shown in
the recorded observation once discovered. This is one preflighted plan step, not
one prompt per internal request.

In hybrid mode, a failed step first receives a deterministic repair. If that
does not work, the model receives only the failed step, its response evidence,
the remaining steps, and relevant findings. It can return a small replacement
workflow. The repair budget is bounded so a live run does not repeatedly ask the
model or resend the same request.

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

For model-generated validation candidates, the parser requires a class from a
closed set and checks it before any automatic approval. Only `basket_idor` is
eligible for the candidate Tier A auto-approval path. Other known classes are
held before a request; unknown classes are rejected by the parser. This gate
does not add target routes or response fields to shared execution logic.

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

The client has timeouts, retry handling, provider fallback, and JSON response parsing. Groq GPT-OSS requests use low reasoning effort so the answer remains within the output budget. If a Groq account rejects server-side JSON mode, the client retries once with the JSON-only prompt and parses the returned object. If the model is unavailable, curated workflows can still be generated from the findings.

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

The validation summary grades recorded evidence separately from the human decision
and legacy hypothesis status.
E0 means no strong, specific passing assertion was recorded and is `unsubstantiated`;
E1 means a strong assertion was observed once; E2 requires a strong final-effect assertion
and a distinct successful independent observation. A source label by itself does not count
as corroboration. Only E2 is shown as `verified`. A hypothesis can retain status
`confirmed` for backward compatibility while still requiring evidence review; the report
lists the missing requirement and explicitly says when it is not independently verified.
Without `--lab-oracle`, the validator has no independent effect oracle. Human approval
records that the reviewer allowed a proposal and its steps to proceed. It does not
independently establish that the proposed chain is true.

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

The tool is a working workflow prototype, but several areas need further work for reliable use across many different CTF frameworks:

- fallback workflows cover common patterns and cannot understand every custom request schema; unbound fallback routes are deliberately skipped rather than guessed
- generic mode cannot always infer JSON, form, multipart, or field-name conventions
- some chains currently produce probes rather than complete exploitation checks
- the guided race fallback sends one sequential POST and checks an accepted status only; it records no state readback and cannot reach E1. A separate concurrent-burst executor requires an explicit final-effect assertion and is not wired into that guided fallback
- SSTI arithmetic evaluation is supported, while engine-specific command verification is not complete
- deserialization parser responses do not prove code execution
- scanner files, including the second crawl, use a directory per run. Detailed reports include its path. Summary reports omit it.
- benchmark recall depends on target-specific ground truth. The label_coverage field counts labelled families with and without proposals.
- browser-only behavior such as stored XSS is outside the HTTP executor
- the tool does not yet provide an interactive request editor or replay shell

## 11. Further scope

The current layer mapping and claim boundaries are documented in
[`docs/CASCADE_ALIGNMENT.md`](docs/CASCADE_ALIGNMENT.md).

HAR and OpenAPI files can add passive route hints. HAR entries from a different
origin are ignored, and request values, cookies, authorization headers, and
bodies are not retained. Imported artifacts do not cause requests by
themselves. For example:

    ./.venv/bin/python main.py http://127.0.0.1:3000 --profile juice-shop \
      --openapi api.yaml --har browser-traffic.har --output scan-report.json

### Better target understanding

- parse HTML forms and infer field names
- import raw HTTP requests
- learn request formats from captured traffic
- automatically discover and validate GraphQL schemas
- identify public and authenticated routes

### Stronger chain execution

- add conditional workflow branches
- connect the concurrent-burst executor to a guided race workflow with a safe, explicit final-effect check
- add multipart file-upload support
- support CSRF token refresh and session renewal
- extend multi-session IDOR coverage to more application-specific object and account workflows
- compare object state before and after a request
- add browser automation for JavaScript-dependent challenges
- add WebSocket request support

### Better reasoning

- feed response observations into a bounded repair loop
- let the model choose the next scanner based on evidence
- use a persistent finding index across runs
- add local vulnerability knowledge packs
- rank plans using observed evidence as well as model confidence
- reduce duplicate prompts across related chain families

### Better CTF workflow

- add doctor, recon, plan, run, replay, and report subcommands
- support pause and resume for long scans
- add request budgets and an overall run deadline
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

The repository contains offline tests for normalization, scanner orchestration, confidence parsing, LLM response cleanup, variable extraction, request assertions, JWT creation, fallback behavior, authentication context detection, isolated sessions, unresolved dependencies, and target profiles.

Run them with:

    pytest -q

The tests verify backend logic without requiring a live target. End-to-end results still depend on the selected target, installed scanners, model provider, and target-specific ground truth.

## 13. Project status

See [Evidence and confidence review](QUALITY.md) for phases 6 and 8, including private summaries, reviewer grades and comparisons between saved reports.

The current project provides a modular pipeline for reconnaissance, finding normalization, model-assisted chain planning, stateful HTTP validation, JWT helper actions, and report generation.

Its main value for CTF practice is the connection between discovery and proof. The tool does not stop at listing isolated scanner findings. It attempts to construct a sequence, carries real values between requests, records evidence from every step, and separates an interesting probe from a confirmed final effect.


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
