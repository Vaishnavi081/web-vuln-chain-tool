"""Small cited guidance catalog used alongside target-specific RAG findings."""

from __future__ import annotations

import re


GUIDANCE = (
    {
        "id": "OWASP-AUTHZ",
        "title": "Authorization Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
        "tags": {"authz", "authorization", "idor", "bola", "access-control", "privilege"},
        "summary": (
            "Authentication and authorization answer different questions. Check permission "
            "for the specific resource and action on every request."
        ),
        "limit": "This general guidance does not show that the scanned application has an authorization flaw.",
    },
    {
        "id": "OWASP-WSTG-AUTHZ",
        "title": "Web Security Testing Guide 4.5: Authorization Testing",
        "url": "https://wstg.owasp.org/stable/4-Web_Application_Security_Testing/05-Authorization_Testing/",
        "tags": {"authz", "authorization", "idor", "bola", "access-control", "privilege"},
        "summary": (
            "Authorization testing compares what a known role can access against the "
            "resources and actions that role should be allowed to use."
        ),
        "limit": "A route or object identifier alone does not establish unauthorized access.",
    },
    {
        "id": "OWASP-SQLI",
        "title": "SQL Injection Prevention Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        "tags": {"injection", "sqli", "sql", "database", "authn", "login"},
        "summary": (
            "SQL injection occurs when untrusted input changes query syntax. Parameterized "
            "queries keep data values separate from query structure."
        ),
        "limit": "An input field or unusual response does not establish that input changes a database query.",
    },
    {
        "id": "OWASP-JWT",
        "title": "JSON Web Token Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html",
        "tags": {"jwt", "token", "session", "authn", "authz", "authentication", "authorization"},
        "summary": (
            "A signed JWT protects its claims with a signature. The application must verify "
            "the token and relevant claims before trusting identity or privilege data."
        ),
        "limit": "Seeing a token or decoding its claims does not establish that the server accepts altered claims.",
    },
    {
        "id": "OWASP-AUTHN",
        "title": "Authentication Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        "tags": {"authn", "authentication", "credential", "login", "password", "session"},
        "summary": (
            "Authentication verifies a claimed identity using one or more authenticators. "
            "A login surface by itself does not establish a bypass or a valid credential."
        ),
        "limit": "A form, credential-shaped string, or rejected login response is not proof of authentication bypass.",
    },
    {
        "id": "OWASP-SSRF",
        "title": "Server-Side Request Forgery Prevention Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        "tags": {"ssrf", "server-side-request", "url-fetch", "network", "injection"},
        "summary": (
            "SSRF involves an application using a user-influenced value to make a request "
            "to another network resource. The server-side fetch must be evidenced."
        ),
        "limit": "A URL parameter or redirect response alone does not show a server-originated request.",
    },
    {
        "id": "OWASP-UPLOAD",
        "title": "File Upload Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
        "tags": {"upload", "file-upload", "exposure", "rce", "file"},
        "summary": (
            "Upload controls include allowed extensions and file types, size limits, "
            "authorization, generated names, and storage decisions."
        ),
        "limit": "An accepted upload does not establish that the stored file executes as code.",
    },
    {
        "id": "OWASP-CSRF",
        "title": "Cross-Site Request Forgery Prevention Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
        "tags": {"csrf", "cors", "session", "authn", "authorization", "state-changing"},
        "summary": (
            "Browsers can attach cookies to cross-site requests. State-changing requests "
            "need server-side protections such as validated CSRF tokens or origin checks."
        ),
        "limit": "A CORS header observation by itself does not establish a CSRF weakness or data exposure.",
    },
)


_ALIASES = {
    "nosql_injection_login": {"injection", "authn", "login"},
    "credential_login": {"authn", "credential", "login"},
    "sqli_auth_bypass_to_idor": {"sqli", "authn", "authz", "idor"},
    "jwt_forgery_to_admin": {"jwt", "authn", "authz"},
    "mass_assignment_to_admin": {"authn", "authz", "privilege"},
    "idor_to_account_takeover": {"authz", "idor", "bola"},
    "graphql_introspection_to_bola": {"authz", "bola", "graphql"},
    "path_traversal_to_secret_leak": {"exposure", "file", "authz"},
    "ssrf_to_internal_service": {"ssrf", "network", "injection"},
    "ssti_to_rce": {"injection", "rce"},
    "python_eval_to_rce": {"injection", "rce"},
    "insecure_deserialization_to_rce": {"injection", "rce"},
    "file_upload_to_rce": {"upload", "file-upload", "rce"},
    "race_condition_to_privilege": {"authz", "privilege", "state-changing"},
    "cors_to_data_exposure": {"csrf", "cors", "session"},
}


def retrieve_guidance(chain_type: str, findings: list[dict] | None = None,
                      *, limit: int = 3) -> list[dict]:
    """Return a few relevant source cards using transparent tag/text overlap."""
    query_terms = set(_ALIASES.get(chain_type, set()))
    query_terms.update(re.findall(r"[a-z0-9]+", str(chain_type).casefold()))
    for item in findings or []:
        if not isinstance(item, dict):
            continue
        primary_class = str(item.get("primary_class") or "").casefold()
        if primary_class:
            query_terms.add(primary_class)
        for field in ("type", "value", "source", "detail"):
            query_terms.update(re.findall(r"[a-z0-9]+", str(item.get(field) or "").casefold()))

    ranked = []
    for source in GUIDANCE:
        tags = set(source["tags"])
        title_terms = set(re.findall(r"[a-z0-9]+", source["title"].casefold()))
        score = 3 * len(query_terms & tags) + len(query_terms & title_terms)
        if score:
            ranked.append((score, source))
    ranked.sort(key=lambda pair: (-pair[0], pair[1]["id"]))
    return [
        {"id": source["id"], "title": source["title"], "url": source["url"],
         "summary": source["summary"], "limit": source["limit"], "match_score": score}
        for score, source in ranked[:max(0, int(limit))]
    ]
