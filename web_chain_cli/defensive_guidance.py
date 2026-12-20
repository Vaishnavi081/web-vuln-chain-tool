"""Offline retrieval of curated defensive guidance, never an execution plan.

The corpus contains original paraphrases, not downloaded page contents. Citations
support general guidance, not a claim that a particular finding is exploitable.
"""
from functools import lru_cache
import re

CORPUS_VERSION = "2026-12-19.1"
REVIEWED_ON = "2026-12-19"
BASE = "https://cheatsheetseries.owasp.org/cheatsheets/"


def _entry(key, title, terms, meaning, unvalidated, needed, guidance):
    return dict(id=key, title=f"OWASP {title.replace('_', ' ')}", terms=terms,
                url=f"{BASE}{title}_Cheat_Sheet.html", meaning=meaning,
                unvalidated=unvalidated, evidence_needed=needed, guidance=guidance)


CORPUS = (
    _entry("G-SURFACE", "Attack_Surface_Analysis",
           "configuration endpoint hidden_endpoint discovered_endpoint route form recon technology",
           "A route or configuration observation helps inventory the application's exposed surface.",
           "Reachability alone does not establish a vulnerability or unauthorized access.",
           "The intended exposure, resource owner, and applicable access policy.",
           "Maintain an inventory of entry points, sensitive data flows, and their protection boundaries."),
    _entry("G-AUTHN", "Authentication", "authn authentication login signin password authentication_boundary",
           "An authentication-related label identifies a boundary requiring identity checks.",
           "The label does not establish a bypass, valid credentials, or a valid session.",
           "Authentication configuration and application-side records of the identity decision.",
           "Use MFA where appropriate, protect recovery flows, and require reauthentication for sensitive actions."),
    _entry("G-AUTHZ", "Authorization", "authz authorization access_control idor bola permissions ownership",
           "An access-control label concerns who may act on a particular resource.",
           "A route name or response code alone does not establish an ownership or permission failure.",
           "The intended permission matrix and the recorded identity, resource owner, and authorization decision.",
           "Deny access by default and enforce least privilege and permission checks on every request."),
    _entry("G-SESSION", "Session_Management", "session cookie cookies httponly samesite secure jwt token csrf",
           "A session-related observation concerns how an application maintains authenticated state.",
           "A token or cookie observation does not establish impersonation or session compromise.",
           "Cookie attributes, session lifetime policy, and server-side expiry and invalidation records.",
           "Protect session cookies with Secure, HttpOnly, and appropriate SameSite settings; enforce session expiry and invalidation."),
    _entry("G-HEADERS", "HTTP_Headers", "client_policy header headers cors csp hsts x-powered-by content-security-policy misconfig",
           "Response-policy metadata may describe browser protections or cross-origin permissions.",
           "A missing header or CORS label alone does not establish sensitive browser-readable data.",
           "The complete response headers, response sensitivity, intended origin policy, and credential requirements.",
           "Choose headers for the response context. Restrict credentialed CORS to explicitly trusted origins and avoid unnecessary version disclosure."),
    _entry("G-INPUT", "Input_Validation", "injection parameter input validation sqli xss ssti nosql query",
           "An input-related record identifies data that needs application-side validation.",
           "Parameter discovery or a scanner label does not establish that input is interpreted as code.",
           "The input schema and server-side validation and downstream data-handling implementation.",
           "Validate input syntax and business meaning on the server with allowlists where practical; validation alone is not a complete injection defense."),
    _entry("G-SECRETS", "Secrets_Management", "exposure token_leak secret secrets credential credentials api_key",
           "A possible secret exposure needs review of data sensitivity and who can access it.",
           "A secret-like string does not establish that it is live, privileged, or accepted elsewhere.",
           "Owner-confirmed classification, access scope, and credential lifecycle records, with values redacted.",
           "Centralize secret lifecycle management, limit access, and revoke or rotate secrets when exposure is confirmed."),
    _entry("G-ERRORS", "Error_Handling", "error exception stack trace traceback debug",
           "Error metadata may indicate that internal implementation details were returned.",
           "An error response does not establish code execution or unauthorized data access.",
           "A redacted response and matching application logs identifying what information was disclosed.",
           "Return generic errors to clients and retain diagnostic details in protected server-side logs."),
    _entry("G-UPLOAD", "File_Upload", "upload multipart file_input_names file storage",
           "A file-input record identifies a file handling boundary.",
           "An upload form or accepted file does not establish executable storage or code execution.",
           "File validation rules, storage configuration, access controls, and processing permissions.",
           "Allow only required file types, impose size limits, generate storage names, and store uploads outside the web root where possible."),
    _entry("G-AVAILABILITY", "Denial_of_Service", "availability timeout timed_out rate limit resource capacity",
           "Availability-related metadata warrants review of resource use and service limits.",
           "A scanner timeout alone does not establish application unavailability or its cause.",
           "Scanner completion logs and corresponding service health and resource telemetry.",
           "Bound request sizes and resource consumption, apply suitable rate limits, and monitor capacity."),
    _entry("G-FLOW", "Attack_Surface_Analysis", "data_flow transfer destination component boundary",
           "A data-flow label identifies a possible movement of data between components.",
           "The label does not establish network receipt, storage, or unauthorized disclosure.",
           "The intended data-flow diagram, data classification, and correlated sender and receiver records.",
           "Document data entry and exit points and review the controls around sensitive data and trust boundaries."),
)


@lru_cache(maxsize=1)
def _index():
    from sklearn.feature_extraction.text import TfidfVectorizer
    vectorizer = TfidfVectorizer(token_pattern=r"(?u)\b[\w-]+\b")
    matrix = vectorizer.fit_transform([entry["terms"] for entry in CORPUS])
    return vectorizer, matrix


def retrieve_guidance(finding, limit=2):
    """Rank controlled metadata against curated topic terms; no raw values or URLs."""
    if limit < 1:
        raise ValueError("limit must be positive")
    tags = finding.get("tags") or []
    if not isinstance(tags, (str, list, tuple)):
        tags = []
    tags = tags if isinstance(tags, str) else " ".join(str(tag) for tag in tags)
    # Raw response bodies, values, credentials, and suggested actions are excluded.
    query = " ".join(str(finding.get(key) or "") for key in ("type", "primary_class")) + " " + tags
    detail = finding.get("detail")
    if isinstance(detail, dict) and detail.get("file_input_names"):
        query += " upload multipart file_input_names"
    vectorizer, matrix = _index()
    scores = (matrix @ vectorizer.transform([query]).T).toarray().ravel()
    order = sorted(range(len(CORPUS)), key=lambda i: (-scores[i], CORPUS[i]["id"]))
    return [dict(CORPUS[i], score=round(float(scores[i]), 4))
            for i in order[:limit] if scores[i] > 0]


def _display(value):
    # Prevent terminal control sequences, multiline spoofing, and excessive output.
    return re.sub(r"[^\w .:/-]", "?", str(value))[:100]


def render_finding_guidance(findings):
    lines = ["", "DEFENSIVE GUIDANCE",
             f"Corpus: OWASP paraphrases {CORPUS_VERSION}; reviewed {REVIEWED_ON}.",
             "Local TF-IDF retrieval with template explanations; no model call or live validation.",
             "References support guidance, not confirmation of the recorded finding."]
    references = {}
    for index, finding in enumerate(findings, 1):
        fid = _display(finding.get("finding_id") or finding.get("id") or f"F-{index:03d}")
        lines += ["", f"[{fid}] Recorded type: {_display(finding.get('type', 'unknown'))}; "
                  f"source: {_display(finding.get('source', 'unknown'))}",
                  f"  Recorded evidence status: {_display(finding.get('evidence_status', 'not supplied'))} "
                  "(not independently assessed here)."]
        hits = retrieve_guidance(finding)
        if not hits:
            lines += ["  Meaning: An observation was recorded, but no curated guidance matched its metadata.",
                      "  Still unvalidated: Security relevance and impact.",
                      "  Evidence needed: A classified observation and its supporting source record."]
        for hit in hits:
            references[hit["id"]] = hit
            lines += [f"  Topic: {hit['title']} [{hit['id']}] (relevance {hit['score']:.3f}, not confidence)",
                      f"  Meaning: {hit['meaning']}",
                      f"  Still unvalidated by this summary: {hit['unvalidated']}",
                      f"  Evidence needed for review: {hit['evidence_needed']}",
                      f"  Defensive guidance [{hit['id']}]: {hit['guidance']}"]
    if not findings:
        lines.append("No findings available for guidance retrieval.")
    if references:
        lines += ["", "GUIDANCE REFERENCES"]
        lines.extend(f"[{key}] {hit['title']}: {hit['url']}" for key, hit in sorted(references.items()))
    return "\n".join(lines)
