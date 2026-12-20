"""Review same-origin browser evidence without running scanners or validators."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
from urllib.parse import parse_qsl, quote, urlsplit


def request_path(url):
    return quote(urlsplit(url).path or "/", safe="/%:@!$&'()*+,;=-._~")


def origin(url):
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username is not None:
        raise ValueError("Expected an HTTP(S) URL without credentials")
    if parts.port == 0:
        raise ValueError("Port zero is invalid")
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def has_value(value, marker):
    if isinstance(value, dict):
        return any(has_value(item, marker) for item in value.values())
    if isinstance(value, list):
        return any(has_value(item, marker) for item in value)
    return isinstance(value, str) and value == marker


def query_values(query):
    if len(query) <= 65536:
        for _, value in parse_qsl(query, max_num_fields=512):
            yield value


def json_fields(value, path=""):
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{path}.{key}" if path else key
            yield from json_fields(child, name)
    elif isinstance(value, list):
        for child in value:
            yield from json_fields(child, path)
    elif isinstance(value, str):
        yield path, value


class Session:
    def __init__(self, url, marker=None, api_origins=()):
        self.scope = origin(url)
        self.api_origins = set()
        for api in api_origins:
            parsed = urlsplit(api)
            if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                raise ValueError("--api-origin requires an HTTP(S) origin without path, query or fragment")
            self.api_origins.add(origin(api))
        self.api_origins.discard(self.scope)
        self.marker = marker
        self.salt = os.urandom(16)
        self.events = []
        self.seen = {}
        self.links = []
        self.started = time.monotonic()
        self.sources = {}
        self.page_values = {}
        self.page_attributes = ()
        self.dependency_records = {}
        self.record_routes = {}
        self.pages = None
        self.referrer_samples = {}
        self.receipt_observations = None
        self.last_click = None
        self.candidates = []

    def fingerprint(self, text):
        return hashlib.blake2s(text.encode("utf-8", "surrogatepass"), key=self.salt,
                               digest_size=16).hexdigest()

    def route_id(self, url):
        return hashlib.blake2s(repr((origin(url), request_path(url))).encode(), key=self.salt, digest_size=8).hexdigest()

    def inspect_json(self, url, data, cache_control, header_names=None):
        api = origin(url) in self.api_origins
        if origin(url) != self.scope and not (api and self.marker is None):
            return
        if self.marker is not None:
            if has_value(data, self.marker):
                self.observe("json_value", url)
            return
        route = self.route_id(url)
        public = "public" in {s.strip().lower() for s in cache_control.split(",")}
        missing = None
        if header_names is not None:
            from web_chain_cli.evidence_fusion import HEADER_PURPOSE
            missing = tuple(sorted(HEADER_PURPOSE.keys() - {k.lower() for k in header_names}))
        def visit(value, joined=False):
            if isinstance(value, dict):
                if api:
                    # Join text fields from one parent and one immediate child record.
                    parent = [v.strip() for v in value.values() if isinstance(v, str)]
                    if 1 <= len(parent) <= 4 and all(0 < len(v) <= 160 for v in parent):
                        for child in value.values():
                            for row in child if isinstance(child, list) else (child,):
                                if isinstance(row, dict):
                                    fields = [v.strip() for v in row.values() if isinstance(v, str)]
                                    if 1 <= len(fields) <= 4 and all(0 < len(v) <= 160 for v in fields):
                                        visit(" ".join(parent + fields), joined=True)
                for item in value.values():
                    visit(item)
            elif isinstance(value, list):
                for item in value:
                    visit(item)
            elif isinstance(value, str) and 6 <= len(value.strip()) <= 160:
                value = value.strip()
                tag = self.fingerprint(value)
                if tag not in self.sources and len(self.sources) >= 4096:
                    return
                personal = bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))
                key = (route, personal, public, missing, joined)
                sources = self.sources.setdefault(tag, {})
                if key not in sources and len(sources) < 8:
                    event = self.observe("api_json_value" if api else "json_value", url, key, personal=personal,
                                         **({"match_type": "joined_record_fields" if joined else "single_value"} if api else {}),
                                         public_cache_directive=public,
                                         **({"missing_headers": list(missing)} if missing is not None else {}))
                    if event:
                        sources[key] = event
        visit(data)

    def inspect_page_url(self, url):
        if self.marker is not None or origin(url) != self.scope:
            return
        for value in query_values(urlsplit(url).query):
            if 6 <= len(value.strip()) <= 160 and len(self.page_values) < 512:
                event = self.observe("page_query_value", url)
                if event:
                    self.page_values[self.fingerprint(value.strip())] = event

    def inspect_click(self, url, text):
        self.last_click = None
        if (self.marker is not None or origin(url) != self.scope or not isinstance(text, str)
                or not 6 <= len(text.strip()) <= 160):
            return
        tag = self.fingerprint(text.strip())
        event = self.observe("clicked_dom_text", url, tag, match_type="single_value")
        if event:
            self.last_click = (self.route_id(url), tag, time.monotonic(), event)

    def outbound_matches(self, frame_url, url, content_type="", body=None):
        """Snapshot only matches already known when the browser issues the request."""
        if self.marker is not None or origin(frame_url) != self.scope or origin(url) in self.api_origins | {self.scope}:
            return []
        query = urlsplit(url).query
        fields = [("query", parse_qsl(query, max_num_fields=512) if len(query) <= 65536 else [])]
        mime = content_type.partition(";")[0].strip().lower()
        if body and len(body) <= 65536:
            if mime == "application/x-www-form-urlencoded":
                fields.append(("form", parse_qsl(body.decode("utf-8", "replace"), max_num_fields=512)))
            elif mime in {"application/json", "text/plain"} or mime.endswith("+json"):
                try:
                    parsed = json.loads(body)
                    if mime != "text/plain" or isinstance(parsed, (dict, list)):
                        fields.append(("JSON body", json_fields(parsed)))
                except (ValueError, RecursionError):
                    pass
        matches = []
        for location, values in fields:
            for field, value in values:
                if not 6 <= len(value.strip()) <= 160:
                    continue
                tag = self.fingerprint(value.strip())
                sources = list(self.sources.get(tag, {}).values())
                if self.last_click:
                    route, clicked_tag, observed_at, event = self.last_click
                    if route == self.route_id(frame_url) and clicked_tag == tag and time.monotonic() - observed_at <= 5:
                        sources.append(event)
                if tag in self.page_values:
                    sources.append(self.page_values[tag])
                for src in sources:
                    name = field if field and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,47}", field) else None
                    match = (src["id"], src["kind"], location, tag, name, src.get("match_type"))
                    if match not in matches:
                        matches.append(match)
                    if len(matches) >= 12:
                        return matches
        return matches

    def record_outbound(self, url, method, status, matches, *, outcome="response_observed"):
        scheme, host, port = origin(url)
        display_host = f"[{host}]" if ":" in host else host
        recipient = f"{scheme}://{display_host}:{port}"
        for src_id, kind, location, tag, field, match_type in matches:
            if len(self.links) >= 12:
                break
            reference = tag[:12]
            event = self.observe("cross_origin_request", url, (recipient, method, location, src_id, tag, field, outcome, status),
                                 destination=recipient, method=method, location=location,
                                 status=status, response_outcome=outcome, value_ref=reference,
                                 **({"field": field} if field else {}))
            if not event:
                continue
            pair = [src_id, event["id"]]
            if pair in self.links:
                continue
            source = "first-party JSON response" if kind == "json_value" else "first-party page query"
            if kind == "clicked_dom_text":
                source = "text of a recent click in the main document"
            if kind == "api_json_value":
                source = ("space-joined fields of one configured API record" if match_type == "joined_record_fields"
                          else "a configured API response field")
            response_note = (f"Browser response status: {status}." if status is not None else
                             f"Browser outcome: {outcome}. No response status observed.")
            basis = (f"Value {reference} in {src_id} ({source}) matched the {location} {field or ''} of a "
                     f"later {method} request to {recipient}. {response_note}")
            why = ("Verify that both occurrences represent the same data, classify its sensitivity, "
                   "and check whether this recipient is approved for this field and purpose. "
                   "Receipt, storage and subsequent use require recipient-side evidence.")
            self.links.append(pair)
            self.candidates.append(dict(evidence=pair, category="possible cross-origin disclosure",
                                        basis=basis, review_question=why))
            print(f"Candidate {' + '.join(pair)}. {basis} {why}", flush=True)

    def record_referrer(self, document_url, policy_present, url, method, status, state, origin_header=None, document_status=None):
        if len(self.links) >= 12:
            return
        document = self.observe("initiating_document", document_url, (policy_present, document_status),
                                document_status=document_status, missing_headers=[] if policy_present else ["referrer-policy"])
        if not document:
            return
        scheme, host, port = origin(url)
        recipient = f"{scheme}://{'[' + host + ']' if ':' in host else host}:{port}"
        event = self.observe("outbound_referrer", url, (document["id"], document_url, url, state, method, status, origin_header),
                             initiating_document=document["id"], destination=recipient, method=method,
                             status=status, referer_state=state)
        if not event:
            return
        self.referrer_samples[event["id"]] = (document_url, url, status, origin_header)
        pair = [document["id"], event["id"]]
        if pair in self.links:
            return event["id"]
        self.links.append(pair)
        questions = {
            "absent": "No Referer was sent with this request. Is that expected for this destination?",
            "contains initiating origin": "Was sending the document origin to this destination in Referer intended?",
            "other origin": "Was the other origin in the outgoing Referer expected for this request?",
        }
        question = questions.get(state, "The outgoing Referer could not be determined. Review the request headers.")
        self.candidates.append(dict(evidence=pair, category="cross-origin referrer observation",
                                    basis=f"{method} to {recipient}: outgoing Referer {state}.",
                                    review_question=question))
        return event["id"]

    def inspect_lines(self, url, lines):
        if origin(url) != self.scope:
            return
        for line in lines:
            for src in self.sources.get(self.fingerprint(line.strip()), {}).values():
                if src.get("match_type") == "joined_record_fields":
                    continue
                dst = self.observe("visible_text", url, src["id"])
                if not dst:
                    continue
                pair = [src["id"], dst["id"]]
                if pair in self.links or len(self.links) >= 12:
                    continue
                category = "possible personal-data exposure" if src["personal"] else "observed display of API data"
                why = ("An email-shaped value appeared on screen. Confirm its owner and the viewer's entitlement."
                       if src["personal"] else
                       "This may be ordinary rendering. Confirm the value identifies the same record and its intended audience.")
                if src["personal"] and src["public_cache_directive"]:
                    why += " The response also declared public caching. Verify effective cache policy and whether the value is public."
                self.links.append(pair)
                self.candidates.append(dict(evidence=pair, category=category,
                                            basis="Exact JSON string matched a subsequently sampled visible line.",
                                            review_question=why))
                print(f"Candidate {' + '.join(pair)}: {category}. {why}", flush=True)

    def observe(self, kind, url, group=None, **details):
        external = origin(url) != self.scope
        if not (kind == "api_json_value" and origin(url) in self.api_origins) and external != (kind in {"cross_origin_request", "outbound_referrer"}):
            return
        route = self.route_id(url)
        key = kind, route, group
        if key in self.seen:
            return self.seen[key]
        if len(self.events) >= 200:
            return
        event = dict(id=f"E{len(self.events) + 1}", kind=kind, route_id=route,
                     elapsed_s=round(time.monotonic() - self.started, 2))
        self.events.append(event)
        event.update(details)
        self.seen[key] = event
        print(f"{event['id']}  {kind}  route {route}", flush=True)
        if self.marker is None:
            return event
        for other in self.events[:-1]:
            if other["kind"] != kind and len(self.links) < 12:
                pair = [other["id"], event["id"]]
                self.links.append(pair)
                print(f"  Candidate {' + '.join(pair)}: same test value in JSON and visible text", flush=True)


def capture(session, url, seconds, headless=False):
    from playwright.sync_api import Error, sync_playwright

    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=headless)
        try:
            page = browser.new_page()
            if session.marker is None:
                def clicked(source, text):
                    frame = source["frame"]
                    if frame == page.main_frame and frame.url.startswith(("http://", "https://")):
                        session.inspect_click(frame.url, text)
                page.expose_binding("__reportEvidenceClick", clicked)
                page.add_init_script("""window.addEventListener('click', event => {
                    if (!event.isTrusted || window !== top) return;
                    const el = event.target;
                    const text = el instanceof HTMLElement && !el.isContentEditable &&
                        !el.closest('input,textarea,[contenteditable]') ? el.innerText : '';
                    window.__reportEvidenceClick(text && text.length <= 160 ? text : '');
                }, true);""")
            pending = {}
            document = None

            def navigated(frame):
                try:
                    if frame == page.main_frame:
                        session.last_click = None
                        session.inspect_page_url(frame.url)
                except ValueError:
                    pass

            def issued(request):
                try:
                    if (session.marker is not None or len(pending) >= 256 or
                            origin(request.url) == session.scope or origin(request.frame.url) != session.scope):
                        return
                    mime = request.headers.get("content-type", "")
                    body = (request.post_data_buffer if mime.partition(";")[0].lower() in
                            ("application/json", "text/plain", "application/x-www-form-urlencoded") or
                            mime.partition(";")[0].lower().endswith("+json") else None)
                    matches = session.outbound_matches(request.frame.url, request.url, mime, body)
                    initiator = None
                    if (document and request.frame == page.main_frame and request.resource_type in {"fetch", "xhr"}
                            and request.redirected_from is None and request.frame.url.split("#")[0] == document[0]):
                        initiator = document
                    if matches or initiator:
                        pending[request] = matches, initiator
                except (Error, ValueError, RecursionError):
                    pass

            def received(response):
                nonlocal document
                request = response.request
                if request.resource_type == "document" and request.frame == page.main_frame:
                    document = None
                    if (session.marker is None and response.ok and
                            response.headers.get("content-type", "").split(";")[0].strip().lower() == "text/html"):
                        document = (response.url.split("#")[0], "referrer-policy" in response.headers, response.status)
                snapshot = pending.pop(request, None)
                if not snapshot:
                    return
                matches, initiator = snapshot
                session.record_outbound(response.url, request.method, response.status, matches)
                if initiator:
                    try:
                        referer = request.header_value("referer")
                        state = ("absent" if referer is None else
                                 "contains initiating origin" if origin(referer) == session.scope else "other origin")
                    except (Error, ValueError):
                        referer = None
                        state = "unknown"
                    event_id = session.record_referrer(*initiator[:2], response.url, request.method, response.status, state, request.header_value("origin"), initiator[2])
                    if event_id and session.receipt_observations is not None and state != "unknown":
                        session.receipt_observations.append(dict(phase="baseline", evidence=[event_id],
                            request_id=response.headers.get("x-request-id"), url=request.url,
                            method=request.method, referer=referer))


            def failed(request):
                snapshot = pending.pop(request, None)
                if snapshot:
                    outcome = ("blocked_by_orb" if request.failure == "net::ERR_BLOCKED_BY_ORB"
                               else "request_failed")
                    session.record_outbound(request.url, request.method, None, snapshot[0], outcome=outcome)

            def finished(request):
                try:
                    if request.resource_type not in {"xhr", "fetch", "document"} or origin(request.url) not in session.api_origins | {session.scope}:
                        return
                    if origin(request.url) in session.api_origins and (request.resource_type not in {"fetch", "xhr"}
                            or origin(request.frame.url) != session.scope):
                        return
                    response = request.response()
                    if (session.pages is not None and response and request.resource_type == "document"
                            and request.frame == page.main_frame and origin(request.url) == session.scope):
                        from web_chain_cli.page_review import record_page
                        record_page(session.pages, request, response, session.page_attributes)
                    if not response or not response.ok or "json" not in response.headers.get("content-type", "").lower():
                        return
                    if request.sizes()["responseBodySize"] > 1_000_000:
                        return
                    body = response.body()
                    if len(body) <= 1_000_000:
                        session.inspect_json(request.url, json.loads(body), response.headers.get("cache-control", ""), response.headers.keys())
                except (Error, ValueError, RecursionError):
                    return

            page.on("framenavigated", navigated)
            page.on("request", issued)
            page.on("response", received)
            page.on("requestfailed", failed)
            page.on("requestfinished", finished)
            page.goto(url, wait_until="commit", timeout=15000)
            deadline = time.monotonic() + seconds
            print("Browse in this tab. Close it to review, or wait for the timer.", flush=True)
            while not page.is_closed() and time.monotonic() < deadline:
                try:
                    # Return the URL and match together so a navigation cannot misattribute a hit.
                    snapshot = page.evaluate(r"""([target, marker]) => {
                        if (location.origin !== new URL(target).origin) return null;
                        const text = document.body?.innerText || "";
                        if (marker !== null) return text.includes(marker) ? [location.href, []] : null;
                        return [location.href, text.slice(0, 64000).split(/\r?\n/).slice(0, 1000)
                            .map(s => s.trim()).filter(s => s.length >= 6 && s.length <= 512)];
                    }""", [url, session.marker])
                    if snapshot:
                        if session.marker is None:
                            visible_lines = set(snapshot[1])
                            for key, excerpt in session.dependency_records.items():
                                if excerpt in visible_lines:
                                    session.record_routes[key] = session.route_id(snapshot[0])
                            session.inspect_lines(snapshot[0], [line for line in snapshot[1] if len(line) <= 160])
                        else:
                            session.observe("visible_text", snapshot[0])
                    page.wait_for_timeout(300)
                except Error:
                    if page.is_closed() or not browser.is_connected():
                        break
                    # A page navigation can destroy the JavaScript execution context.
                    time.sleep(0.1)
        finally:
            browser.close()


def review(session):
    reviews = []
    for index, pair in enumerate(session.links):
        print(f"Review {' + '.join(pair)}.")
        if session.candidates:
            candidate = session.candidates[index]
            print(candidate["basis"], candidate["review_question"])
        try:
            while True:
                choice = input("[e]xpected behavior / [f]lag for investigation / [u]nresolved: ").strip().lower()
                if choice in ("e", "f", "u"):
                    break
            reason = input("Reason (omit names and secrets): ").strip()
        except EOFError:
            choice, reason = "u", "Review incomplete"
        reviews.append(dict(evidence=pair, verdict={"e": "expected_sharing", "f": "needs_investigation",
                                                     "u": "unresolved"}[choice], reason=reason))
    return reviews


def write_report(path, report):
    from web_chain_cli.report_contract import prepare
    prepare(report)
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = stream.name
    try:
        with stream:
            json.dump(report, stream, indent=2)
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def main(argv=None, *, live_scan=False):
    parser = argparse.ArgumentParser(prog="exploit-chain scan" if live_scan else "exploit-chain observe",
                                     description="Check response headers and capture passive browser evidence." if live_scan else __doc__)
    parser.add_argument("url")
    parser.add_argument("--api-origin", action="append", default=[], help="Additional exact API origin for JSON source evidence (repeatable)")
    if live_scan:
        from web_chain_cli.raw_reports import add_report_options, report_paths
        add_report_options(parser)
        parser.add_argument("--include-report", action="append", type=Path, default=[],
                            help="Include a saved same-origin evidence inventory locally (repeatable)")
        parser.add_argument("--dependency-records", type=Path, help="Review operator-selected F1/F2/E1 excerpts observed as complete lines on visited incident pages; sends matched excerpts to Groq")
        parser.add_argument("--page-attribute", action="append", default=[], metavar="NAME",
                            help="With --page-review, record this attribute and its value locally (repeatable)")
        parser.add_argument("--page-review", action="store_true",
                            help="Record visited same-origin pages and send status and structure counts to Groq")
        parser.add_argument("--receiver-log", type=Path, help="Trusted receiver JSONL with request_id (X-Request-ID), method, url and nullable referer")
        parser.add_argument("--validate-referrer", action="store_true", help="Approve an observed GET link and repeat the action with a browser-local no-referrer policy")
    parser.set_defaults(marker=None)
    if not live_scan:
        parser.add_argument("--marker", help="Optionally follow a specific public or synthetic value")
    parser.add_argument("--seconds", type=int, default=90)
    parser.add_argument("--headless", action="store_true",
                        help="Observe the initial page and its automatic requests without a visible browser")
    if not live_scan:
        parser.add_argument("--scanner-report", type=Path,
                        help="Retrieve findings from a detailed same-origin report and request model review")
    parser.add_argument("-o", "--output", type=Path, required=True, help="New private review report")
    parser.set_defaults(scanner_report=None)
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= 1800 or (args.marker is not None and not args.marker.strip()):
        parser.error("Supply a nonempty marker and a duration of 1 to 1800 seconds")
    try:
        session = Session(args.url, args.marker, args.api_origin)
        if live_scan and (args.include_report or report_paths(args)):
            from web_chain_cli.evidence_bundle import bundle, inventory
            imported = bundle(args.include_report, session.scope, report_paths(args))
        if live_scan and args.dependency_records:
            records = json.loads(args.dependency_records.read_text(encoding="utf-8"))
            if (not isinstance(records, dict) or set(records) != {"F1", "F2", "E1"}
                    or not all(isinstance(v, str) and 6 <= len(v) <= 512 for v in records.values())
                    or len(set(records.values())) != 3):
                parser.error("Supply distinct F1, F2 and E1 visible excerpts of 6 to 512 characters")
            session.dependency_records = records
        if live_scan and args.page_attribute and not args.page_review:
            parser.error("--page-attribute requires --page-review")
        if live_scan and args.page_review:
            session.page_attributes = [name.lower() for name in args.page_attribute]
            session.pages = []
        if args.scanner_report:
            if args.marker is not None:
                parser.error("--scanner-report uses marker-free evidence")
            from web_chain_cli.evidence_fusion import correlate, load_findings
            findings = load_findings(args.scanner_report, session.scope)
        if args.output.exists():
            parser.error("Choose a new output path")
        from playwright.sync_api import Error
    except ImportError:
        parser.error("Install the browser capture extra with: python -m pip install -e '.[evidence]'")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    try:
        if live_scan:
            from web_chain_cli.evidence_fusion import correlate, scan_headers
            if args.marker is not None:
                parser.error("scan uses marker-free browser evidence")
            scan, findings = scan_headers(args.url)
            print(f"Header scan: {scan['outcome']}, HTTP {scan['status']}, {len(findings)} findings.", flush=True)
            for index, finding in enumerate(findings, 1):
                print(f"S{index}  missing {finding['matcher']}")
        if live_scan and args.receiver_log:
            session.receipt_observations = []
        capture_status = "completed"
        try:
            if args.headless:
                capture(session, args.url, args.seconds, headless=True)
            else:
                capture(session, args.url, args.seconds)
        except Exception as exc:
            if not live_scan:
                raise
            capture_status = "failed"
            print(f"Browser capture failed ({type(exc).__name__}). Saving the header scan and any observations already collected.")
        combined = []
        if args.scanner_report or live_scan:
            combined = correlate(session, findings, local_review=True) if live_scan else correlate(session, findings)
            for item in combined:
                print("Combined review", *item["browser_evidence"], item["status"])
                if "transfer_review" in item:
                    print("Browser value transfer:", item["transfer_review"]["status"])
                for assessment in item.get("model_assessments", []):
                    print(" + ".join(assessment["evidence"]), assessment["explanation"])
                for link in item.get("links", []):
                    print(" + ".join(link["evidence"]), link["support"], "Verify:", link["verify"])
                if item["status"] == "pending_review":
                    try:
                        item["review_note"] = input("Assessment of scanner-to-browser link (blank to defer): ").strip()
                    except EOFError:
                        item["review_note"] = ""
        decisions = review(session)
        report = dict(mode="live_browser", origin=list(session.scope), profile="generic",
                      marker_source="operator" if args.marker else None, observations=session.events,
                      candidates=session.candidates, reviews=decisions,
                      candidate_count=len(session.links), effect="unverified")
        if live_scan:
            report["mode"] = "live_header_and_browser_review"
            report["capture_status"] = capture_status
            report["scanner_review"] = dict(scan=scan, findings=[
                dict(id=f"S{i}", route_id=session.route_id(f["value"]),
                     **{k:v for k,v in f.items() if k != "value"})
                for i,f in enumerate(findings, 1)], results=combined)
            print(f"Human review: {len(session.links)} browser pairs, "
                  f"{sum(link['status'] == 'pending_review' for row in combined for link in row['links'])} "
                  "scanner-supported links.")
            if args.page_review:
                from web_chain_cli.page_review import assess_pages
                report["pages"] = session.pages
                for page in session.pages:
                    print(page["id"], page["status"], page["path"])
                assessment = assess_pages(session.pages)
                report["page_review"] = assessment
                print("Groq page review:", assessment["status"])
                for item in assessment["hypotheses"]:
                    print("Exposure hypothesis:", *item["evidence"], item["hypothesis"])
                    print("Evidence:", item["attribute"], item["support"], "Human review:", item["verify"])
            if args.dependency_records:
                from web_chain_cli.dependency_review import review as review_dependency
                dependency = dict(source="operator_selected_visible_excerpts", routes=session.record_routes,
                                  status="insufficient_observed_evidence")
                if session.record_routes.keys() == session.dependency_records.keys():
                    try:
                        assessment = review_dependency(session.dependency_records, "observed incident dependency attribution")
                        dependency.update(status="reviewed", assessment=assessment)
                        decision = assessment["review"]
                        print("Dependency review:", decision["decision"], decision["joint_assessment"])
                        print("Event evidence:", decision["e1_quote"])
                    except (ValueError, RuntimeError, OSError) as exc:
                        dependency.update(status="review_failed", error_type=type(exc).__name__)
                report["dependency_review"] = dependency
                print("Dependency review status:", dependency["status"])
            if args.validate_referrer:
                from web_chain_cli.referrer_check import approved_checks
                report["validation"] = approved_checks(session, findings, combined, args.seconds, args.headless)
            else:
                print("Validation was not run.")
            if args.receiver_log:
                from web_chain_cli.receiver_evidence import compare_receipts
                report["receiver_evidence"] = compare_receipts(args.receiver_log, session.receipt_observations)
        if args.scanner_report:
            report["scanner_review"] = dict(input_file=args.scanner_report.name,
                                           retrieval="same origin/path, then TF-IDF over check identity, meaning and response context",
                                           results=combined)
        if live_scan and (args.include_report or report_paths(args)):
            from collections import Counter
            imported["sources"]["current"] = dict(mode=report["mode"], capture_status=capture_status)
            imported["records"].extend(inventory(report, session.scope, "current"))
            imported["counts"] = dict(Counter(item["category"] for item in imported["records"]))
            report["evidence_bundle"] = imported
            print("Evidence inventory", imported["counts"])
        write_report(args.output, report)
        print(f"{len(session.events)} observations, {len(decisions)} reviewed pairs. Report: {args.output}")
    except Error:
        parser.error("Could not capture the browser session. Check Chrome installation and target availability.")
    except OSError as exc:
        parser.error(str(exc))
    return int(live_scan and (scan["outcome"] != "completed" or capture_status != "completed"))
