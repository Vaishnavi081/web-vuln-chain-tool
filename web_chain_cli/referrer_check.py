"""Operator-approved browser comparison for an observed referrer-policy finding."""


class BrowserControlError(Exception):
    """A browser control could not run or completed with a Playwright error."""


class PlaywrightUnavailable(BrowserControlError):
    """Playwright is required only when an operator starts a browser control."""


def control(document, target, seconds, headless, receipt=None):
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError as exc:
        raise PlaywrightUnavailable(
            "Install the evidence extra to run an approved browser control."
        ) from exc

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel="chrome", headless=headless)
            try:
                page = browser.new_page(service_workers="block")
                response = page.goto(document, wait_until="load", timeout=15000)
                if not response or response.url != document or not response.ok:
                    return None
                # Capture only requests issued after this specific document receives the control.
                page.evaluate("""() => {
                    const meta = document.createElement('meta');
                    meta.name = 'referrer';
                    meta.content = 'no-referrer';
                    document.head.append(meta);
                }""")
                eligible = set()
                active = True

                def issued(req):
                    nonlocal active
                    if req.is_navigation_request() and req.frame == page.main_frame:
                        active = False
                        eligible.clear()
                    if (active and req.url == target and req.method == "GET" and req.redirected_from is None
                            and req.resource_type in {"fetch", "xhr"} and req.frame == page.main_frame
                            and req.frame.url.split("#")[0] == document):
                        eligible.add(req)
                page.on("request", issued)
                print("Control ready. Repeat the approved action in this tab.", flush=True)
                response = page.wait_for_event("response", predicate=lambda r: r.request in eligible,
                                               timeout=seconds * 1000)
                req = response.request
                if receipt is not None:
                    receipt.update(request_id=response.headers.get("x-request-id"), referer=req.header_value("referer"))
                return response.status, req.header_value("origin"), req.header_value("referer")
            finally:
                browser.close()
    except Error as exc:
        raise BrowserControlError(str(exc)) from exc


def approved_checks(session, findings, combined, seconds, headless):
    results = []
    events = {event["id"]: event for event in session.events}
    headers = {f"S{i}": f["matcher"] for i, f in enumerate(findings, 1)}
    for row in combined:
        for link in row["links"]:
            ids = link["evidence"]
            if len(ids) != 3 or link["status"] != "pending_review" or headers.get(ids[0]) != "referrer-policy":
                continue
            dst = events[ids[-1]]
            if (dst["kind"] != "outbound_referrer" or dst["method"] != "GET"
                    or dst["initiating_document"] != ids[1] or dst["referer_state"] != "contains initiating origin"
                    or not 200 <= dst["status"] < 300):
                continue
            document, target, status, origin = session.referrer_samples[ids[-1]]
            token = "+".join(ids)
            result = dict(evidence=ids, check="browser_document_no_referrer", approved=False,
                          outcome="skipped", destination=dst["destination"], method="GET",
                          before=dict(status=status, referer="present", origin_present=origin is not None))
            results.append(result)
            try:
                answer = input(f"Type {token} to check GET to {dst['destination']} (Enter skips): ")
            except EOFError:
                answer = ""
            if answer.strip() != token:
                continue
            result.update(approved=True, outcome="inconclusive")
            try:
                observations = getattr(session, "receipt_observations", None)
                if observations is None:
                    after = control(document, target, seconds, headless)
                else:
                    receipt = dict(phase="approved_control", evidence=ids, url=target, method="GET")
                    after = control(document, target, seconds, headless, receipt)
                    if after is not None:
                        observations.append(receipt)
            except BrowserControlError as exc:
                after = None
                result["error_type"] = type(exc.__cause__).__name__ if exc.__cause__ else type(exc).__name__
            if after is None:
                result["reason"] = "No comparable response recorded within the control session."
            else:
                code, new_origin, referer = after
                result["after"] = dict(status=code, referer="absent" if referer is None else "present",
                                       origin_present=new_origin is not None)
                result["changes"] = dict(referer_removed=referer is None, origin_changed=new_origin != origin,
                                         status_changed=code != status)
                if code == status and new_origin == origin:
                    result["outcome"] = "referrer_suppressed" if referer is None else "referrer_still_present"
                else:
                    result["reason"] = "HTTP status or outgoing Origin also changed."
            print(token, result["outcome"], result.get("changes", result.get("reason")), flush=True)
    if not results:
        print("No eligible scanner-supported referrer link.")
    return results
