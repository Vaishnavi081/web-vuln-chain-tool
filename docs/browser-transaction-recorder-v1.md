# Browser transaction recorder v1

## Purpose

The recorder closes the acquisition boundary documented in
[Workflow evidence acquisition boundary v1](autonomous-workflow-acquisition-boundary-v1.md).
It observes an operator's browser session and writes a sanitized HAR-compatible
artifact for the existing passive HAR analyzer. It does not replay requests,
submit forms on its own, load a profile, or run validation.

## Capture behavior

`exploit-chain record URL --principal-ref LABEL -o capture.har` launches a
Playwright browser and keeps it open for the requested interval. The operator
uses the application normally and can close the tab to finish early. The
recorder listens for requests dispatched by pages in that browser context and
responses observed for those requests. It retains requests whose origin
matches the initial URL's scheme, host, and effective port.

Each HAR entry contains the request method, sanitized URL and query metadata,
status, capture timestamp, elapsed time, sequence number, request/response
header subset, and JSON bodies when available. Elapsed time runs from the
browser request event through its request-finished or request-failed event. A
`_web_chain` extension labels
each entry as browser-dispatched and records whether a response was observed.
Page links and form actions are recorded separately in
`log._web_chain_capture.route_hints`. A route hint is explicitly marked as
undispatched and is not added as an operation in `log.entries`.

The capture has one operator-supplied opaque principal label and one generated
or operator-supplied session label. These labels describe the recorded browser
context. Explicit login response and Authorization evidence remains in the
sanitized HAR as opaque references, which lets the existing principal-context
reconstructor independently bind supported authentication flows. Use a
separate recorder invocation for a separately labelled browser context.

## Sanitization and provenance

Request and response bodies are not copied verbatim. Values that pass the
analyzer's frozen reference-shape gate become per-capture keyed opaque
references. Other scalar values become `[opaque]`, which keeps labels and
small counters from becoming new correlation evidence after sanitization.
Values under sensitive field or parameter names are replaced by `[redacted]`,
apart from recognized authentication token fields, which become opaque
references so the current principal-context reconstruction can still
correlate them. The ephemeral HMAC key is never written. Authorization
credentials are pseudonymized, cookies are redacted, other headers are omitted
except a small metadata allowlist, and non-JSON response bodies are omitted.
URL fragments are removed. Identifier-shaped path segments are pseudonymized.

The HAR includes capture ID, source, origin, principal/session labels, capture
times, scope, and redaction-policy metadata. A mode-0600 adjacent
`capture.har.manifest.json` records the HAR SHA-256, byte count, dispatched,
responded and completed request counts, and hint count. The hash verifies the saved artifact. It
does not make a new live capture byte-for-byte reproducible because browser
timing, application-generated values, and the private pseudonymization key
change per capture.

## Controlled browser result

The independent loopback archive application in
[`fixtures/browser_workflow_demo.py`](../fixtures/browser_workflow_demo.py)
provides a small login, create, and read workflow with a visible unvisited Help
link. The reproducible driver in
[`benchmarking/browser_transaction_recorder_demo.py`](../benchmarking/browser_transaction_recorder_demo.py)
uses Playwright to click through the real page. The recorder captures the
browser's actual network events, rather than consuming a separately authored
HAR. The UI actions are scripted for repeatability. The product CLI also
supports an operator-driven visible browser session.

The saved capture and result are in
[`data/browser_transaction_recorder_v1/runs/local-archive-01/`](../data/browser_transaction_recorder_v1/runs/local-archive-01/).
The run observed four browser-dispatched requests and four responses. The Help
link was retained as one undispatched route hint. The frozen analyzer
normalized four operations and recovered one create-to-read dependency and
one interaction link. It reconstructed one principal context. It emitted zero
security candidates and dispatched zero validation requests. This is an
acquisition and value-flow result. The application workflow used one
principal, so the capture does not establish cross-principal access or an
authorization defect.

The HAR was passed through the existing `analyze_har_inputs` implementation
used by the ordinary `--har` path. Relationship reasoning was unchanged for
this run. The recorder evaluation checks the analyzer source fingerprint
against the frozen six-case evaluation manifest before and after capture. The
result fingerprint is `30bfe5b43f1172b1c0e4af9022c7c92ea6dc7a01a3bdd0c1eaf188f4d21c21d0`.
The test suite separately checks the recorder's serialization and sanitization
contract.

## Run it

Install the browser extra and a Playwright browser if they are not already
available.

```sh
python -m pip install -e '.[evidence]'
python -m playwright install chromium
```

Capture an authorized workflow by hand with the visible browser.

```sh
exploit-chain record 'http://127.0.0.1:8000/' \
  --principal-ref local-operator-a \
  --seconds 180 \
  --output reports/scans/browser-session.har
```

Replay the saved artifact through the profile-free HAR analyzer with
`analyze_har_inputs([path], target_url)`. The automated local demo can be run
with a fresh output path.

```sh
python benchmarking/browser_transaction_recorder_demo.py \
  --output data/browser_transaction_recorder_v1/runs/local-archive-next/capture.har
```

## Limits

The first implementation captures requests from one browser context and
requires the operator to exercise the workflow. It does not autonomously
discover which interactions to try, create accounts, or switch principal
labels during one capture. Non-JSON response bodies are omitted, multipart
request bodies are omitted, and named form values are represented only for
JSON and URL-encoded bodies. The recorder captures same-origin request
traffic, not page text or every client-side route declaration. As with any
browser evidence, an observed request/response sequence does not establish
resource identity, permission intent, or security impact.
