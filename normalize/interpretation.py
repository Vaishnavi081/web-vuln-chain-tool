"""Evidence-driven finding interpretation.

This module deliberately contains application-independent vocabulary only.  It
classifies observations from scanners and gives an analyst useful next steps;
it never turns a route name into proof of a vulnerability.
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from validation.evidence import finding_evidence_assessment, has_partial_evidence


FINDING_CLASSES = (
    "exposure", "authn", "authz", "session", "injection", "data_flow",
    "client_policy", "availability", "configuration",
)

CLASS_FAMILIES = {
    "exposure": ("path_traversal_to_secret_leak", "file_upload_to_rce"),
    "authn": ("sqli_auth_bypass_to_idor", "php_type_juggling_to_auth_bypass",
              "nosql_injection_login"),
    "authz": ("idor_to_account_takeover", "mass_assignment_to_admin",
              "graphql_introspection_to_bola", "file_upload_to_rce"),
    "session": ("jwt_forgery_to_admin", "cors_misconfig_to_data_theft",
                "open_redirect_to_auth_theft", "csrf_to_admin_action"),
    "injection": ("sqli_auth_bypass_to_idor", "ssti_to_rce", "python_eval_to_rce", "ssrf_to_internal_metadata",
                   "prototype_pollution_to_privilege"),
    "data_flow": ("ssrf_to_internal_metadata", "path_traversal_to_secret_leak"),
    "client_policy": ("cors_misconfig_to_data_theft", "open_redirect_to_auth_theft"),
    "availability": ("race_condition_to_privilege",),
    "configuration": ("file_upload_to_rce", "cors_misconfig_to_data_theft"),
}

FAMILY_CLASS_HINTS = {
    "file_upload_to_rce": "configuration",
    "path_traversal_to_secret_leak": "exposure",
    "ssrf_to_internal_metadata": "data_flow",
    "cors_misconfig_to_data_theft": "client_policy",
    "open_redirect_to_auth_theft": "session",
    "idor_to_account_takeover": "authz",
    "mass_assignment_to_admin": "authz",
    "jwt_forgery_to_admin": "session",
    "sqli_auth_bypass_to_idor": "injection",
    "php_type_juggling_to_auth_bypass": "authn",
    "ssti_to_rce": "injection",
    "python_eval_to_rce": "injection",
    "insecure_deserialization_to_rce": "injection",
    "race_condition_to_privilege": "availability",
    "graphql_introspection_to_bola": "authz",
    "prototype_pollution_to_privilege": "injection",
}

# A partial result is more specific than the broad class used for graph
# construction.  Keep this data-driven so future families can add their own
# bounded, non-executing follow-up guidance without changing the validator.
FAMILY_PARTIAL_GUIDANCE = {
    "mass_assignment_to_admin": {
        "what_this_establishes": (
            "The registration response returned the requested privileged field for the test account."
        ),
        "what_this_does_not_establish": (
            "It does not establish that the account received effective admin privileges or can access "
            "admin-only resources. The login and protected-resource checks were not completed."
        ),
        "suggested_manual_tests": (
            "Finish the reviewed login step for the test account, then compare its access to a "
            "protected resource with the unauthenticated response.",
        ),
    },
    "file_upload_to_rce": {
        "what_this_establishes": (
            "The upload workflow accepted and/or made a submitted file retrievable; "
            "the observed filter or storage boundary is incomplete."
        ),
        "what_this_does_not_establish": (
            "It does not establish server-side code execution, a web-accessible directory listing, "
            "or impact beyond the recorded response."
        ),
        "suggested_manual_tests": (
            "In an explicitly authorized lab, review whether a server configuration file upload is possible and whether the server applies it.",
            "Compare case-variant and alternate-extension handling (.PHP, .pHp, .php5, .phar) using harmless canary content.",
            "Check whether the observed storage directory exposes a listing, without accessing unrelated files.",
        ),
    },
}

CLASS_GUIDANCE = {
    "exposure": (
        "A scanner or response exposed a potentially sensitive resource or value.",
        "It does not establish that the value is secret, usable, or accepted by another endpoint.",
        ("Verify the same-origin resource manually and redact secrets in saved evidence.",
         "Check whether access is consistent for an unauthenticated and an authorized session."),
    ),
    "authn": (
        "An authentication-related boundary or input surface was observed.",
        "It does not establish an authentication bypass or a valid session.",
        ("Compare authorized and unauthenticated responses without changing the target state.",
         "Review session creation, expiry, and error handling around the observed form or endpoint."),
    ),
    "authz": (
        "An authorization-sensitive route, object reference, or access-control signal was observed.",
        "It does not establish access to another principal's data or a privilege change.",
        ("Test ownership checks with two explicitly authorized test accounts.",
         "Compare the response for the caller's object and a different test object's identifier."),
    ),
    "session": (
        "A session, token, redirect, or cross-origin policy signal was observed.",
        "It does not establish token theft, forgery, or cross-origin data access.",
        ("Inspect cookie flags, token audience/expiry, and redirect destinations.",
         "Repeat the check with a controlled Origin or redirect value and record headers only."),
    ),
    "injection": (
        "An input or parameter is a candidate injection surface based on its name, route, or scanner metadata.",
        "It does not establish interpretation of a payload or code/data access.",
        ("Use a harmless canary and compare a baseline response with one changed input.",
         "Record validation errors and response-shape changes before considering a family-specific test."),
    ),
    "data_flow": (
        "A route appears to accept, retrieve, or transfer data between components.",
        "It does not establish unauthorized data flow or server-side request behavior.",
        ("Trace the input to the response using a unique benign marker.",
         "Confirm whether the server contacts only the intended same-origin resource."),
    ),
    "client_policy": (
        "A browser-facing policy or cross-origin signal was observed.",
        "It does not establish that a victim browser can read sensitive data.",
        ("Review the complete policy headers and credential mode.",
         "Use a controlled origin and a non-sensitive test account for corroboration."),
    ),
    "availability": (
        "A state-changing or resource-intensive surface was observed.",
        "It does not establish a race condition, denial of service, or durable state impact.",
        ("Measure one-request baseline behavior and server-side idempotency.",
         "Only after approval, use a small bounded concurrency test with rollback."),
    ),
    "configuration": (
        "A site structure, response header, form, or other configuration observation was recorded.",
        "It does not establish exploitability or a security-impacting misconfiguration.",
        ("Verify the observation on a repeat request and inspect the relevant response headers.",
         "Compare the setting with the application's intended security policy."),
    ),
}


def _safe_route_template(value: object) -> str:
    """Return a replayable route while replacing query values with a canary.

    Scanner values can contain credentials, tokens, or long response-derived
    strings.  The CLI needs a useful route for a human replay, but it must not
    echo those values into a validation recipe.  Keep parameter names and use a
    deterministic benign marker for every value.
    """
    text = str(value or "")
    try:
        parsed = urlsplit(text)
    except ValueError:
        return "/"
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if parsed.query:
        try:
            names = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        except ValueError:
            names = []
        if not names:
            names = [part.split("=", 1)[0] for part in parsed.query.split("&") if part]
        if names:
            path += "?" + "&".join(f"{name}=BENIGN_CANARY" for name in names if name)
    return path


def _validation_steps(item: dict, primary_class: str) -> list[dict]:
    """Build a bounded, reproducible human validation recipe for a finding.

    These are manual replay/comparison instructions preserving the observed HTTP
    method, parameter names, and body field shape without leaking captured
    values. They never assert that a finding is exploitable.
    """
    route = _safe_route_template(item.get("value"))
    detail = item.get("detail") if isinstance(item.get("detail"), dict) else {}
    raw_detail = str(item.get("detail") or "")
    observed_method = str(detail.get("method", "GET")).upper()
    allowed_methods = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
    method = observed_method if observed_method in allowed_methods else "GET"
    raw_body_fields = detail.get("body_fields") or detail.get("input_names") or []
    if not isinstance(raw_body_fields, (list, tuple)):
        raw_body_fields = []
    body_fields = [
        str(name).strip() for name in raw_body_fields
        if str(name).strip()
    ]
    body_template = None
    body_headers = {}
    if method in {"POST", "PUT", "PATCH"} and body_fields:
        body_template = {
            name: ("<AUTHORIZED_TEST_VALUE>" if any(k in name.casefold() for k in ("pass", "token", "secret", "key", "auth"))
                   else f"<TEST_{name.upper()[:24]}>")
            for name in body_fields[:12]
        }
        content_type = str(detail.get("content_type") or "").strip()
        if "form" in content_type.casefold() or str(detail.get("body_shape") or "").casefold() == "form":
            body_headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body_headers["Content-Type"] = "application/json"

    param_name = ""
    if raw_detail.startswith("param="):
        param_name = raw_detail.split("=", 1)[1].split()[0].strip()
    if param_name and "?" not in route:
        route = f"{route}?{param_name}=BENIGN_CANARY"

    replay = {
        "title": ("Manual state-changing replay with authorized test data"
                  if method in {"POST", "PUT", "PATCH", "DELETE"}
                  else "Replay the recorded observation"),
        "method": method,
        "path": route,
        "headers": dict(body_headers),
        **({"body": body_template} if body_template is not None else {}),
        "expected": (
            f"The same {method} route and response shape should be observable; this confirms reachability only."
        ),
    }

    rule_id = str(item.get("rule") or item.get("source_rule") or "").strip()
    cwe_ids = [str(c).strip() for c in (item.get("cwe_ids") or []) if str(c).strip()]
    severity = str(item.get("severity") or "").strip().lower()
    if str(item.get("source") or item.get("source_tool") or "").lower() == "nuclei" and rule_id:
        cwe_note = f" ({', '.join(cwe_ids[:3])})" if cwe_ids else ""
        sev_note = f" [{severity}]" if severity and severity != "info" else ""
        return [
            {
                **replay,
                "title": f"Re-verify scanner rule {rule_id}{sev_note}{cwe_note}",
                "expected": (
                    f"Confirm whether the condition reported by rule {rule_id} still reproduces on a fresh response. "
                    "A single template match is E1 (observed); independent corroboration is needed for E2."
                ),
            },
            {
                "title": "Confirm impact with a controlled benign check",
                "method": method,
                "path": route,
                "headers": dict(body_headers),
                **({"body": body_template} if body_template is not None else {}),
                "expected": "Record status code, relevant headers, and non-sensitive response structure showing the defect (not just HTTP 200).",
            },
        ]

    if "BENIGN_CANARY" in route:
        owner_route = route.replace("BENIGN_CANARY", "<OWNER_TEST_ID>")
        other_route = route.replace("BENIGN_CANARY", "<OTHER_TEST_ID>")
    else:
        sep = "&" if "?" in route else "?"
        owner_route = f"{route}{sep}id=<OWNER_TEST_ID>"
        other_route = f"{route}{sep}id=<OTHER_TEST_ID>"

    recipes = {
        "exposure": [
            replay,
            {"title": "Compare access with and without an authorized test session",
             "method": "GET", "path": route,
             "headers": {"Cookie": "<AUTHORIZED_TEST_COOKIE>"},
             "expected": "Record whether the resource differs between unauthenticated and authorized test sessions; redact any sensitive values."},
        ],
        "authn": [
            replay,
            {"title": "Test the authentication boundary with a controlled invalid credential",
             "method": method, "path": route,
             "headers": dict(body_headers),
             **({"body": body_template} if body_template is not None else {}),
             "expected": "Verify rejection behavior (status/error shape) and rate limiting; a new session/token is required to claim an auth bypass."},
        ],
        "authz": [
            replay,
            {"title": "Request an object owned by test account A (owner)",
             "method": method, "path": owner_route,
             "headers": {"Authorization": "Bearer <TEST_ACCOUNT_A_TOKEN>", **body_headers},
             **({"body": body_template} if body_template is not None else {}),
             "expected": "The owner account should be able to access its own test object."},
            {"title": "Request test account B's object using account A's session",
             "method": method, "path": other_route,
             "headers": {"Authorization": "Bearer <TEST_ACCOUNT_A_TOKEN>", **body_headers},
             **({"body": body_template} if body_template is not None else {}),
             "expected": "Broken object-level authorization is supported only if account A receives account B's data (not 401/403/404 or identical public data)."},
        ],
        "session": [
            replay,
            {"title": "Repeat with a controlled Origin header",
             "method": method, "path": route,
             "headers": {"Origin": "https://authorized-test-origin.invalid", **body_headers},
             "expected": "Record cookie attributes, token scope/expiry, and CORS/redirect headers; a single header alone does not prove theft."},
        ],
        "client_policy": [
            replay,
            {"title": "Compare a controlled Origin response",
             "method": method, "path": route,
             "headers": {"Origin": "https://authorized-test-origin.invalid", **body_headers},
             "expected": "Check whether the Origin is reflected alongside Access-Control-Allow-Credentials: true; both are needed for a cross-origin read claim."},
        ],
        "injection": [
            replay,
            {"title": f"Mutate {param_name or 'one input field'} with a harmless canary",
             "method": method, "path": route,
             "headers": dict(body_headers),
             **({"body": body_template} if body_template is not None else {}),
             "expected": "Compare status, response shape, and error messages against the baseline replay; a difference alone does not prove code execution or data access."},
        ],
        "data_flow": [
            replay,
            {"title": "Trace a benign marker through the response",
             "method": method, "path": route,
             "headers": dict(body_headers),
             **({"body": body_template} if body_template is not None else {}),
             "expected": "Confirm the marker reaches only the intended same-origin component; do not request internal or unrelated resources."},
        ],
        "availability": [
            replay,
            {"title": "Repeat one request after the baseline",
             "method": method, "path": route, "headers": dict(body_headers),
             "expected": "Compare latency and status for a single request; no concurrency or load test is part of this recipe."},
        ],
        "configuration": [
            replay,
            {"title": "Inspect the relevant response headers",
             "method": "GET", "path": route, "headers": {},
             "expected": "Confirm the same header, form, or route observation on a fresh response; configuration evidence is not exploit proof."},
        ],
    }
    return recipes.get(primary_class, [replay])


def _tokens(item: dict) -> str:
    detail = item.get("detail", "")
    if isinstance(detail, dict):
        detail = " ".join(str(value) for value in detail.values())
    tags = item.get("tags", [])
    if isinstance(tags, str):
        tags = tags.split(",")
    value = item.get("value", "")
    return " ".join(str(part) for part in (item.get("type", ""), value, detail, *tags)).lower()


def classify_primary(item: dict) -> str:
    """Classify an observed finding without claiming that it is exploitable."""
    kind = str(item.get("type", "")).lower()
    if item.get("spa_fallback") or kind == "spa_fallback_group":
        return "configuration"
    text = _tokens(item)
    tags = item.get("tags", [])
    if isinstance(tags, str):
        tags = [part.strip().lower() for part in tags.split(",")]
    else:
        tags = [str(part).lower() for part in tags]
    status = (item.get("response_context") or {}).get("status")
    detail = item.get("detail") if isinstance(item.get("detail"), dict) else {}
    file_fields = detail.get("file_input_names") or []

    if kind == "credential_exposure":
        return "exposure"


    # Explicit configuration/misconfiguration tags are authoritative.  A
    # missing-header description must not be reclassified as authn merely
    # because the prose mentions an Authorization header.
    if any(tag in {"configuration", "misconfig", "headers"} for tag in tags):
        return "configuration"
    if any(tag in {"sqli", "xss", "ssti", "ssrf", "xxe", "injection", "nosql"} for tag in tags):
        return "injection"
    if any(tag in {"idor", "bola", "access-control", "authz", "authorization"} for tag in tags):
        return "authz"
    if any(tag in {"authn", "authentication", "login", "auth", "bypass"} for tag in tags):
        return "authn"
    if any(tag in {"session", "cookie", "jwt", "oauth", "csrf"} for tag in tags):
        return "session"
    if any(tag in {"cors", "headers", "client-policy", "browser"} for tag in tags):
        return "client_policy"
    # Do not treat a form field named ``password`` as a disclosed password.
    # Endpoint/form discovery is a surface observation; concrete exposure is
    # represented by the dedicated normalized types or an explicit secret
    # signal.  This avoids inflating exposure counts from ordinary login HTML.
    concrete_exposure_terms = ("secret", "credential", "api key", "token leak", "private key")
    if kind == "token_leak" or (
            any(word in text for word in concrete_exposure_terms)
            and kind not in {"endpoint", "hidden_endpoint", "discovered_endpoint", "parameter", "live_response", "response"}
    ):
        return "exposure"
    if any(word in text for word in ("sql injection", "xss", "ssti", "ssrf", "inject", "parameter")):
        return "injection"
    if kind == "parameter":
        return "injection" if any(name in text for name in ("id", "user", "file", "url", "query", "search")) else "configuration"
    if kind == "discovered_endpoint" and file_fields:
        return "configuration"
    if kind in {"endpoint", "hidden_endpoint", "discovered_endpoint"}:
        path = urlsplit(str(item.get("value", ""))).path.lower()
        if any(part in path for part in ("/admin", "/manage", "/private", "/api/")):
            return "authz"
        if any(part in path for part in ("/login", "/signin", "/auth", "/register", "/signup")):
            return "authn"
        if status in (401, 407):
            return "authn"
        if status == 403:
            return "authz"
        return "configuration"
    if kind in {"live_response", "response"}:
        return "configuration"
    return "availability"


def interpret_finding(item: dict, *, finding_id: str | None = None) -> dict:
    primary_class = item.get("primary_class") or classify_primary(item)
    establishes, does_not, manual_tests = CLASS_GUIDANCE[primary_class]
    if item.get("spa_fallback") or str(item.get("type", "")).lower() == "spa_fallback_group":
        return {
            "primary_class": "configuration",
            "what_this_establishes": (
                "Several ffuf paths returned the same response-size signature; this may be an SPA fallback."
            ),
            "what_this_does_not_establish": (
                "The grouped paths are not treated as real application endpoints or evidence of a vulnerability."
            ),
            "chain_roles": [],
            "candidate_families": [],
            "candidate_exploits": [],
            "suggested_manual_tests": [
                "Compare a grouped path response with the application entry page before treating the path as a route."
            ],
            "validation_steps": [],
            **({"finding_id": finding_id} if finding_id else {}),
        }
    try:
        from config.settings import CHAIN_TYPES
        candidate_families = [family for family in CLASS_FAMILIES.get(primary_class, ())
                              if family in CHAIN_TYPES]
    except Exception:
        candidate_families = list(CLASS_FAMILIES.get(primary_class, ()))
    detail = item.get("detail") if isinstance(item.get("detail"), dict) else {}
    if str(item.get("type", "")).lower() == "credential_exposure":
        candidate_families = []
        kind = str(detail.get("exposure_kind") or "credential-like response field")
        pair_available = detail.get("credential_pair_available") is True
        establishes = (
            ("A username or email and password candidate were detected in "
             f"{kind}; credential values are redacted from the report."
             if pair_available else
             f"A credential-like field or response header ({kind}) was detected; "
             "its value is redacted from the report.")
        )
        does_not = (
            "This does not establish that the value is valid, current, accepted by an endpoint, "
            "or privileged."
        )
        manual_tests = (
            "During the authorized assessment, have a human analyst check the disclosed credentials at the discovered login route; treat a successful login as authentication evidence only.",
            "If authentication succeeds, compare the same page before and after login and review only owner-approved resources for authorization boundaries.",
            "Remove the credential comment from served source and rotate the credentials if they are still active.",
        )
    if detail.get("file_input_names"):
        establishes = "A multipart form and its file input were observed at the recorded route."
        does_not = "It does not establish that file validation is bypassable, that storage is web-accessible, or that code executes."
        manual_tests = (
            "Upload a benign non-executable control file and record the response path.",
            "Review filename, MIME, size, and storage-location validation with a harmless test matrix.",
        )
    result = {
        "primary_class": primary_class,
        "what_this_establishes": establishes,
        "what_this_does_not_establish": does_not,
        "chain_roles": ["candidate_surface"],
        "candidate_families": candidate_families,
        "candidate_exploits": [
            {"family": family, "tested": False, "outcome": "not_attempted"}
            for family in candidate_families
        ],
        "suggested_manual_tests": list(manual_tests),
        "validation_steps": _validation_steps(item, primary_class),
    }
    if finding_id:
        result["finding_id"] = finding_id
    return result


def annotate_findings(findings: list[dict]) -> list[dict]:
    """Attach stable IDs and interpretation metadata to normalized findings."""
    annotated = []
    for index, original in enumerate(findings, 1):
        item = dict(original)
        fid = str(item.get("finding_id") or item.get("id") or f"F-{index:03d}")
        item["finding_id"] = fid
        item["id"] = fid
        item.update(interpret_finding(item, finding_id=fid))
        assessment = finding_evidence_assessment(item)
        item["evidence_grade"] = assessment["grade"]
        item["verification_state"] = assessment["verification_state"]
        item["evidence_review_requirements"] = assessment["review_requirements"]
        item["assertion_strengths"] = assessment["assertions"]
        annotated.append(item)
    return annotated


def hypothesis_outcome(hypothesis: dict) -> str:
    """Return a report-facing outcome while retaining legacy status values."""
    if hasattr(hypothesis, "status"):
        status = str(hypothesis.status).lower()
        evidence = hypothesis.evidence or []
    else:
        status = str(hypothesis.get("status", "pending")).lower()
        evidence = hypothesis.get("evidence") or []
    if status == "confirmed":
        return "confirmed"
    # A meaningful intermediate assertion remains useful when a later step
    # fails or is deferred. The chain can stay inconclusive while the report
    # preserves the effect that was actually observed.
    if has_partial_evidence(evidence) and status != "pending":
        return "partial"
    if status in {"observed", "suspected"}:
        return "observed"
    if status == "inconclusive":
        return "inconclusive"
    return "failed"


def promote_partial_findings(findings: list[dict], hypotheses: list[dict]) -> list[dict]:
    """Promote verified intermediate effects into first-class findings.

    This is intentionally evidence-driven: no route, filename, or application
    name is introduced.  A finding is emitted only when an executed assertion
    passed and the family did not reach its explicit final confirmation.
    """
    result = list(findings)
    existing = {
        (str(item.get("source")), str(item.get("value")), str(item.get("family")))
        for item in result
    }
    next_index = len(result) + 1
    for hypothesis in hypotheses:
        if hypothesis_outcome(hypothesis) != "partial":
            continue
        family = str(hypothesis.get("chain_type", "unknown"))
        evidence = hypothesis.get("evidence") or []
        passed = [
            item for item in evidence
            if item.get("ok") is True and not item.get("baseline")
        ]
        if not passed:
            continue
        strongest = passed[-1]
        value = strongest.get("url") or strongest.get("path")
        if not value:
            steps = hypothesis.get("steps") or []
            value = steps[min(len(passed), len(steps)) - 1].get("path") if steps else None
        value = value or f"family:{family}"
        key = ("validator", str(value), family)
        if key in existing:
            continue
        primary_class = FAMILY_CLASS_HINTS.get(family, "configuration")
        establishes = strongest.get("reason") or f"An intermediate assertion for {family} passed."
        fid = f"F-{next_index:03d}"
        finding = {
            "finding_id": fid,
            "id": fid,
            "type": "partial_finding",
            "value": value,
            "source": "validator",
            "family": family,
            "severity": "medium",
            "detail": establishes,
            "response_context": {"status": strongest.get("status_code")} if strongest.get("status_code") else {},
            "primary_class": primary_class,
            "evidence_status": "partial",
            "individual_evidence": [{
                key: strongest[key] for key in (
                    "ok", "status_code", "error", "assertions",
                    "confirmation_assertions", "confirmation_ok",
                    "corroborated", "independent_observation",
                ) if key in strongest
            }],
        }
        finding.update(interpret_finding(finding, finding_id=fid))
        family_guidance = FAMILY_PARTIAL_GUIDANCE.get(family)
        if family_guidance:
            finding.update(family_guidance)
        # Keep the structured fields at the finding top level for report and
        # graph consumers that do not understand nested interpretation yet.
        finding["what_this_establishes"] = (
            family_guidance.get("what_this_establishes") if family_guidance
            else establishes
        )
        finding["what_this_does_not_establish"] = (
            family_guidance.get("what_this_does_not_establish") if family_guidance
            else hypothesis.get("validation_reason")
            or "The family's explicit final-effect assertion did not pass."
        )
        finding["chain_roles"] = ["partial_effect"]
        finding["candidate_families"] = [family]
        finding["candidate_exploits"] = [{"family": family, "tested": True, "outcome": "partial"}]
        assessment = finding_evidence_assessment(finding)
        finding["evidence_grade"] = assessment["grade"]
        finding["verification_state"] = assessment["verification_state"]
        finding["evidence_review_requirements"] = assessment["review_requirements"]
        finding["assertion_strengths"] = assessment["assertions"]
        result.append(finding)
        existing.add(key)
        next_index += 1
    return result
