"""Correlate existing scanner labels with observed browser flows for human review."""
from collections import defaultdict
import json
import http.client
import re
import unicodedata
from urllib.parse import quote, urlsplit


from web_chain_cli.live_evidence import origin, request_path


LABELS = {
    "token_leak": "possible sensitive data exposure",
    "access_control": "authorization audience access policy",
    "hidden_endpoint": "resource visibility exposure",
    "endpoint": "resource endpoint inventory",
    "parameter": "request input inventory",
}
SOURCES = {"nuclei", "katana", "arjun", "ffuf", "header_scan"}
HEADER_PURPOSE = {
    "content-security-policy": "document scripts resources loading rendering",
    "permissions-policy": "document browser feature delegation",
    "x-permitted-cross-domain-policies": "legacy client cross domain policy files",
    "referrer-policy": "outgoing request referrer URL disclosure",
    "cross-origin-embedder-policy": "document embedding cross origin resource requirements",
    "cross-origin-opener-policy": "document window opener isolation",
    "cross-origin-resource-policy": "browser resource response cross origin loading restrictions",
    "strict-transport-security": "transport HTTPS downgrade protection",
}


# Minimum evidence for the particular header-related effect we can assess.
# These describe review prerequisites, not all browser semantics of each header.
HEADER_SCOPE = {
    "cross-origin-resource-policy": ("requested resource response", "incoming cross-origin no-cors load", "response body made available"),
    "content-security-policy": ("governing execution context", "script load or execution", "script executed in that context"),
    "referrer-policy": ("initiating HTML document", "outbound Referer header", "initiating origin in Referer"),
    "cross-origin-embedder-policy": ("embedding context", "incoming resource load", "cross-origin resource embedded"),
    "cross-origin-opener-policy": ("top-level document", "window interaction", "cross-origin opener relationship retained"),
    "permissions-policy": ("governing document", "feature use", "controlled feature used"),
    "x-permitted-cross-domain-policies": ("policy-serving resource", "legacy client policy lookup", "legacy client honored cross-domain policy"),
    "strict-transport-security": ("HTTPS host policy", "transport navigation", "insecure transport observed"),
    "x-frame-options": ("framed document", "incoming frame navigation", "document framed"),
    "x-content-type-options": ("loaded resource response", "resource load", "MIME-dependent resource processing"),
}


def observed_scope(src, dst):
    if (src["kind"] == "initiating_document" and dst["kind"] == "outbound_referrer"
            and dst.get("initiating_document") == src["id"]):
        effect = ("initiating origin in Referer" if dst.get("referer_state") == "contains initiating origin"
                  else "Referer absent" if dst.get("referer_state") == "absent" else "origin disclosure unverified")
        return "initiating HTML document", "outbound Referer header", effect
    resource = {"json_value": "source JSON response", "page_query_value": "page query"}.get(src["kind"], "unknown")
    if dst["kind"] == "visible_text":
        return resource, "same-origin display", "matching text visible"
    if dst["kind"] == "cross_origin_request":
        location = dst.get("location")
        field = location if location in {"query", "form", "JSON body"} else "unspecified field"
        return resource, "outbound cross-origin request", f"matching value in {field}"
    return resource, "unknown", "unknown"


def header_checks(records, src, dst):
    axes = ("resource", "direction", "effect")
    observed = dict(zip(axes, observed_scope(src, dst)))
    checks = {}
    for record in records:
        matcher = record.get("matcher")
        required = HEADER_SCOPE.get(matcher)
        is_header = record.get("rule") == "http-missing-security-headers"
        corroborated = bool(is_header and matcher and matcher in src.get("missing_headers", [])
                            and record.get("response_context", {}).get("matcher_status") is True)
        prerequisites = dict(zip(axes, required)) if is_header and required else {}
        missing = [axis for axis, value in prerequisites.items() if observed[axis] != value]
        if src["kind"] == "initiating_document":
            ctx = record.get("response_context", {})
            if ctx.get("media_type") != "text/html":
                missing.append("document_media_type")
            if src.get("document_status") is None or ctx.get("status") != src["document_status"]:
                missing.append("document_status")
            corroborated = corroborated and not any(axis.startswith("document_") for axis in missing)
        checks[record["id"]] = dict(configuration_corroborated=corroborated, required=prerequisites,
                                    unmet=missing, eligible=bool(corroborated and prerequisites and not missing))
    return observed, checks


def scan_headers(url):
    """Inspect one uncredentialed HTTP response without following redirects."""
    scheme, host, port = origin(url)
    parts = urlsplit(url)
    target = request_path(url)
    if parts.query:
        target += "?" + quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
    connection = (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(
        host, port, timeout=10)
    try:
        connection.request("GET", target, headers={"Connection": "close"})
        with connection.getresponse() as response:
            mime = response.headers.get_content_type() if response.getheader("Content-Type") else None
            summary = dict(status=response.status, media_type=mime, outcome="completed")
            findings = []
            for header in HEADER_SCOPE:
                if header == "strict-transport-security" and scheme != "https":
                    continue
                if response.getheader(header) is None:
                    findings.append(dict(type="access_control", source="header_scan", value=url,
                                         rule="http-missing-security-headers", matcher=header,
                                         response_context=dict(type="http", scheme=scheme, status=response.status,
                                                               media_type=mime, matcher_status=True)))
            return summary, findings
    except (OSError, http.client.HTTPException) as exc:
        return dict(status=None, outcome="connection_failed", error=type(exc).__name__), []
    finally:
        connection.close()


def review_fields(finding):
    fields = {}
    for key in ("rule", "matcher"):
        value = finding.get(key)
        if isinstance(value, str) and re.fullmatch(r"[\w.-]{1,128}", value):
            fields[key] = value
    ctx = finding.get("response_context")
    if isinstance(ctx, dict):
        safe = {k: v for k, v in ctx.items() if (
            (k in ("scheme", "type") and v in ("http", "https", "dns", "ssl", "tcp")) or
            (k == "matcher_status" and isinstance(v, bool)) or
            (k == "status" and isinstance(v, int) and 100 <= v <= 599) or
            (k == "media_type" and isinstance(v, str) and re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", v)))}
        if safe:
            fields["response_context"] = safe
    return fields


def load_findings(path, scope):
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("Use a detailed scanner report containing target and findings")
    if not isinstance(report.get("target"), str) or origin(report["target"]) != scope:
        raise ValueError("Scanner report and browser target must have the same origin")
    return report["findings"]


def rank_findings(records, category):
    from sklearn.feature_extraction.text import TfidfVectorizer

    query = ("sensitive data exposure recipient" if "cross-origin" in category else
             "sensitive data authorization audience" if "personal" in category else
             "resource visibility audience access policy")
    query += (" outgoing request cross origin URL disclosure" if "cross-origin" in category else
              " browser rendering visible text from JSON resource response")
    def document(r):
        rule, matcher = r.get("rule", ""), r.get("matcher", "")
        description = ("missing response header " + HEADER_PURPOSE.get(matcher, "")
                       if rule == "http-missing-security-headers" else LABELS[r["type"]])
        return " ".join([description, rule, matcher, *map(str, r.get("response_context", {}).values())])
    model = TfidfVectorizer()
    matrix = model.fit_transform([document(r) for r in records])
    scores = (matrix @ model.transform([query]).T).toarray().ravel()
    order = sorted(range(len(records)), key=lambda i: (-round(float(scores[i]), 12),
                   records[i].get("rule", ""), records[i].get("matcher", ""), records[i]["id"]))
    return [dict(records[i], retrieval_score=round(float(scores[i]), 4))
            for i in order]


def propose(context):
    from reasoning.llm_client import ask_llm
    system = ("Review recorded evidence of application data handling. Select the one scanner label "
              "most relevant to the observed flow only if it raises a concrete confidentiality or "
              "audience question specific to the observed behavior. Consider the named matcher and "
              "response context. A missing header alone does not explain ordinary same-origin rendering. "
              "Do not infer cross-origin access from missing headers or from a same-origin display. "
              "Unknown status or MIME must remain unknown. An inventory entry alone is insufficient. A shared route cannot "
              "establish causation. Only an eligible scanner_id may be selected. If none are eligible, "
              "return null. Return JSON with scanner_id, browser_link (copy the two browser IDs in order), "
              "and assessments (an object keyed by EVERY supplied scanner ID). For each assessment write "
              "one concise evidence-based sentence comparing its relevance to the observed behavior. "
              "Keep each assessment keyed to its own scanner ID. Refer to its property or evidence "
              "gap; the renderer supplies its exact header name alongside it. "
              "Explain any preference over a higher-ranked alternative. On abstention explain what "
              "is missing. Distinguish independently observed configuration from its unproven impact. "
              "Do not suggest tests or actions.")
    ids = [r["id"] for r in context["scanner_records"]]
    schema = {"type": "object", "additionalProperties": False,
              "required": ["scanner_id", "browser_link", "assessments"],
              "properties": {"scanner_id": ({"enum": [None, *context["eligible"]], "type": ["string", "null"]}
                                            if context["eligible"] else {"type": "null"}),
                             "browser_link": {"type": "array", "items": {"type": "string"}},
                             "assessments": {"type": "object", "additionalProperties": False,
                                             "required": ids, "properties": {
                                                 r["id"]: {"type": "string", "description":
                                                           f"Assessment of {r.get('matcher') or r['type']} only"}
                                                 for r in context["scanner_records"]}}}}
    if not context["eligible"]:
        del schema["properties"]["scanner_id"]
        schema["properties"]["decision"] = {"type": "string", "enum": ["abstain"]}
        schema["required"] = ["decision", "browser_link", "assessments"]
        system = ("This is an abstention-only evidence review. No candidate has independent support. "
                  "Return JSON containing exactly decision (the string abstain), browser_link (copy its two IDs), "
                  "and assessments (one short factual sentence for EVERY candidate, keyed by its scanner ID). "
                  "For each check explain which necessary observation is missing. Same-origin display alone "
                  "does not establish an unauthorized effect. Use the header belonging to each ID. "
                  "Do not include a scanner_id or give instructions.")
    reply = json.loads(ask_llm(json.dumps(context), system=system, response_schema=schema,
                               max_tokens=2048, retries=0))
    if isinstance(reply, dict) and not context["eligible"] and reply.get("decision") == "abstain":
        reply.setdefault("scanner_id", None)
    if not isinstance(reply, dict) or "scanner_id" not in reply:
        raise ValueError("Invalid model response")
    return reply


def review_value_transfer(src, dst):
    """Review a measured value match separately from scanner attribution."""
    from reasoning.llm_client import ask_llm
    pair = [src["id"], dst["id"]]
    context = dict(evidence=pair, source="clicked DOM text" if src["kind"] == "clicked_dom_text" else "configured API JSON",
                   match=src["match_type"],
                   destination="another origin", location=dst["location"],
                   comparison="exact after trimming; joined fields use one space",
                   browser_outcome=dst.get("response_outcome", "unknown"))
    schema = {"type": "object", "additionalProperties": False,
              "properties": {"decision": {"type": "string", "enum": ["review", "abstain"]},
                             "evidence": {"type": "array", "items": {"type": "string"}}},
              "required": ["decision", "evidence"]}
    system = ("Assess whether this observed correspondence warrants human review of recipient and purpose. "
              "A match does not establish unauthorized disclosure, intent or causation. Return review or "
              "abstain with the exact two evidence IDs in order.")
    try:
        reply = json.loads(ask_llm(json.dumps(context), system=system, response_schema=schema,
                                   max_tokens=2048, retries=0))
        if (isinstance(reply, dict) and reply.get("evidence") == pair
                and reply.get("decision") in ("review", "abstain")):
            return dict(status="pending_review" if reply["decision"] == "review" else "model_abstained",
                        evidence=pair, attribution="browser_value_match", model_input=context, reply=reply)
    except (ValueError, RuntimeError):
        pass
    return dict(status="model_unavailable_or_invalid", evidence=pair, attribution="browser_value_match")


def correlate(session, findings, select=propose, *, local_review=False):
    by_route = defaultdict(list)
    for index, finding in enumerate(findings, 1):
        if not isinstance(finding, dict):
            continue
        url, kind = finding.get("value"), finding.get("type")
        if not isinstance(url, str) or not isinstance(kind, str) or kind not in LABELS:
            continue
        try:
            if origin(url) != session.scope:
                continue
        except ValueError:
            continue
        route = session.route_id(url)
        source = str(finding.get("source"))
        by_route[route].append(dict(id=f"S{index}", type=kind, route_id=route,
                                    source=source if source in SOURCES else "other", **review_fields(finding)))
    events = {event["id"]: event for event in session.events}
    results = []
    for flow in session.candidates:
        first, last = flow["evidence"]
        src, dst = events[first], events[last]
        records = by_route.get(src["route_id"], [])
        if local_review:
            # Check every header on the observed route for this local audit.
            ranked = retrieved = records
        else:
            ranked = rank_findings(records, flow["category"]) if records else []
            retrieved = [r for r in ranked[:5] if r["retrieval_score"] > 0]
        item = dict(browser_evidence=[first, last], ranking=ranked, retrieved=retrieved, status="no_relevant_scanner_evidence")
        results.append(item)
        if local_review:
            observed, checks = header_checks(retrieved, src, dst)
            links = [dict(evidence=[first, last], status="observed_match",
                          support=flow["basis"], verify=flow["review_question"])]
            for r in retrieved:
                if checks[r["id"]]["eligible"]:
                    links.append(dict(evidence=[r["id"], first, last], status="pending_review",
                                      support=f"Scanner and browser both record missing {r['matcher']} on the source response.",
                                      verify=flow["review_question"]))
            item.update(observed_scope=observed, header_checks=checks, links=links,
                        status="pending_review" if len(links) > 1 else "browser_evidence_only")
            continue
        if src["kind"] in {"clicked_dom_text", "api_json_value"} and dst["kind"] == "cross_origin_request":
            item["transfer_review"] = review_value_transfer(src, dst)
            item["links"] = [dict(evidence=[first, last], status="observed_match",
                                  support=flow["basis"], verify=flow["review_question"])]
        if not retrieved:
            continue
        observed, checks = header_checks(retrieved, src, dst)
        item["observed_scope"] = observed
        item["header_checks"] = checks
        eligible = {r["id"]: r["matcher"] for r in retrieved if checks[r["id"]]["eligible"]}
        item["links"] = [dict(evidence=[first, last], status="observed_match",
                              support=flow["basis"], verify=flow["review_question"])]
        context = dict(browser_link=[first,last], observed=[src["kind"], dst["kind"]], category=flow["category"],
                       eligible=eligible, observed_scope=observed, header_checks=checks,
                       eligibility_basis="corroborated configuration and evidence for the governed resource, direction and effect",
                       same_source_route=True, scanner_records=[{k: v for k, v in r.items()
                       if k not in ("route_id", "retrieval_score")} for r in retrieved])
        if dst.get("response_outcome") in {"blocked_by_orb", "request_failed", "response_observed"}:
            context["browser_response_outcome"] = dst["response_outcome"]
        try:
            reply = select(context)
        except (RuntimeError, ValueError):
            item["status"] = "model_unavailable_or_invalid"
            continue
        ids = {r["id"] for r in retrieved}
        if not isinstance(reply, dict) or reply.get("browser_link") != [first,last] or "scanner_id" not in reply:
            item["status"] = "invalid_model_citation"
            continue
        selected, notes = reply["scanner_id"], reply.get("assessments")
        if (selected is not None and (not isinstance(selected,str) or selected not in ids)
                or not isinstance(notes,dict) or set(notes) != ids
                or any(not isinstance(v,str) or not v.strip() or len(v)>900 or
                       set(re.findall(r"\b[ES]\d+\b", v)) - (ids | {first,last}) for v in notes.values())):
            item["status"] = "invalid_model_citation"
            continue
        item["model_assessments"] = [dict(evidence=[r["id"],first,last], explanation=notes[r["id"]])
                                     for r in retrieved]
        for assessment, r in zip(item["model_assessments"], retrieved):
            if r.get("matcher") in HEADER_PURPOSE:
                sentence = "".join("-" if unicodedata.category(c) == "Pd" else c.lower()
                                   for c in assessment["explanation"])
                mentioned = {header for header in HEADER_PURPOSE if header in sentence}
                assessment["matcher"] = r["matcher"]
                if mentioned and r["matcher"] not in mentioned:
                    assessment["explanation"] = "Model explanation withheld: header name did not match this citation."
                    assessment["citation_error"] = True
        if any(a.get("citation_error") for a in item["model_assessments"]):
            item["status"] = "invalid_model_citation_abstained"
            continue
        if selected not in eligible:
            item["status"] = "model_abstained" if selected is None else "unsupported_selection_abstained"
            item["decision_basis"] = ("No retrieved finding establishes the required resource, direction and effect."
                                      if not eligible else "Model did not select a corroborated finding.")
            continue
        item["status"] = "pending_review"
        item["links"].insert(0, dict(evidence=[selected, first, last], status="corroborated_configuration",
                            support=f"Both observations record missing {eligible[selected]}. " + notes[selected],
                            verify="Confirm applicability to this response and audience. The match does not establish impact."))
    return results
