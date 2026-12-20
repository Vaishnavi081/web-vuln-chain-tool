"""Executes a Hypothesis as a real HTTP request sequence against the live
target, carrying state between steps so a genuine multi-step *chain* can be
proven (or discarded as a false positive).

Core capabilities:
  1. Variable extraction:
     - JSON dot-path: `extract: {"token": "authentication.token"}`
     - HTML/Text Regex: `extract_regex: {"csrf": "name=['\\"]user_token['\\"] value=['\\"]([^'\\"]+)"}`
     - Response Header: `extract_header: {"redirect": "Location"}`
     - Session Cookie: `extract_cookie: {"session_id": "PHPSESSID"}`
  2. Variable substitution:
     - Recursively substitutes `{{name}}` anywhere in method, path, headers, query params, or body.
  3. Multi-format body encoding:
     - JSON: `body: {"key": "val"}` (default for dict/list)
     - Form-urlencoded: `body_format: "form"` or `headers: {"Content-Type": "application/x-www-form-urlencoded"}`
     - Plain string / raw: `body: "raw data"`
  4. Rich assertions (`expect`):
     - `status` (int) / `status_in` (list of ints)
     - `body_contains` (string) / `body_does_not_contain` (string or list)
     - `body_regex` (regex pattern string)
     - `body_differs_from` ({"step": <1-based prior HTTP step>})
     - `body_differs_from_unauthenticated` (true; same-URL baseline comparison)
     - `json_has` (dotted path in JSON)
     - `header_has` ({header_name: expected_substring_or_value})
     - `header_matches` ({header_name: regex_pattern})
  5. Dynamic redirect control:
     - Auto-disables `allow_redirects` if the step tests for 3xx status or inspects Location headers.
"""

import base64
import os
import re
import urllib.parse
from typing import Any
from collections.abc import Mapping
import requests
from reasoning.hypothesis import Hypothesis
from validation.discovery import contains_flag_pattern, extract_response_references
from validation.evidence import assertion_strength
from config.scope import ScopeContract, scoped_session

_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


def _redact_values(value, secrets):
    """Remove runtime candidate values from response evidence recursively."""
    replacements = sorted(
        (str(item) for item in secrets if item is not None and str(item)),
        key=len,
        reverse=True,
    )
    if isinstance(value, str):
        for secret in replacements:
            value = value.replace(secret, "[REDACTED]")
        return value
    if isinstance(value, dict):
        return {key: _redact_values(item, replacements) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_values(item, replacements) for item in value]
    return value


def _unresolved_variables(value) -> set[str]:
    """Return template names that were not bound before a request executes."""
    if isinstance(value, str):
        return {match.group(1) for match in _VAR_RE.finditer(value)}
    if isinstance(value, Mapping):
        names = set()
        for key, item in value.items():
            names.update(_unresolved_variables(key))
            names.update(_unresolved_variables(item))
        return names
    if isinstance(value, (list, tuple)):
        names = set()
        for item in value:
            names.update(_unresolved_variables(item))
        return names
    return set()


def _normalize_target_url(path: str, base_url: str) -> str:
    """Safely builds full URL. If path is already absolute (http://...), returns it directly."""
    if not path:
        return base_url.rstrip("/") + "/"
    if path.startswith("http://") or path.startswith("https://"):
        return path
    if path.startswith("/"):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}{path}"
    return base_url.rstrip("/") + ("/" + path.lstrip("/"))


def _substitute(value, context: dict):
    """Recursively replace {{name}} placeholders using context values.
    Unknown names are left intact so failures are visible rather than silent."""
    if isinstance(value, str):
        # Preserve the original type when a placeholder occupies the whole
        # value, which matters for JSON booleans, numbers, and nulls.
        exact = _VAR_RE.fullmatch(value)
        if exact and exact.group(1) in context:
            return context[exact.group(1)]
        return _VAR_RE.sub(lambda m: str(context.get(m.group(1), m.group(0))), value)
    if isinstance(value, dict):
        return {k: _substitute(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, context) for v in value]
    return value


def _dig(data, dotted_path: str):
    """Follow a dotted path (e.g. 'authentication.token', 'data.0.id') into
    nested dict/list JSON. Returns None if any segment is missing."""
    cur = data
    for seg in dotted_path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(seg)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            if seg not in cur:
                return None
            cur = cur[seg]
        else:
            return None
    return cur


def _response_json(response):
    try:
        return response.json()
    except Exception:
        return None


def _get_header_ci(headers: dict, name: str, default: Any = None) -> Any:
    """Case-insensitive header lookup with optional default value."""
    if not headers or not isinstance(headers, Mapping):
        return default
    name_lower = name.lower()
    for k, v in headers.items():
        if k.lower() == name_lower:
            return v
    return default


def _check_expect(response: requests.Response, step: dict,
                  prior_responses: list[requests.Response] | None = None) -> tuple[bool, str]:
    """Evaluate a step's success criteria. Returns (ok, human-readable reason)."""
    # Legacy: explicit expect_status wins if present
    legacy_status = step.get("expect_status")
    if legacy_status is not None:
        ok = response.status_code == legacy_status
        return ok, f"status {response.status_code} (wanted {legacy_status})"

    expect = step.get("expect")
    if not isinstance(expect, dict):  # string or absent -> loose 2xx check
        ok = 200 <= response.status_code < 300
        return ok, f"status {response.status_code} (wanted 2xx)"

    ok = True
    reasons = []

    # 1. Status checks
    if "status" in expect:
        this = response.status_code == expect["status"]
        ok &= this
        reasons.append(f"status {response.status_code}=={expect['status']}:{this}")
    if "status_in" in expect:
        this = response.status_code in expect["status_in"]
        ok &= this
        reasons.append(f"status {response.status_code} in {expect['status_in']}:{this}")

    # 2. Positive & Negative Body substring checks
    if "body_contains" in expect:
        needle = str(expect["body_contains"])
        this = needle.casefold() in response.text.casefold()
        ok &= this
        reasons.append(f"body_contains '{needle[:30]}':{this}")

    if "body_does_not_contain" in expect:
        forbidden = expect["body_does_not_contain"]
        if isinstance(forbidden, str):
            forbidden = [forbidden]
        for needle in forbidden:
            this = str(needle).casefold() not in response.text.casefold()
            ok &= this
            reasons.append(f"body_does_not_contain '{str(needle)[:30]}':{this}")

    # 3. Body Regex checks
    if "body_regex" in expect:
        pattern = str(expect["body_regex"])
        try:
            this = re.search(pattern, response.text) is not None
            ok &= this
            reasons.append(f"body_regex '{pattern[:30]}':{this}")
        except re.error as e:
            ok = False
            reasons.append(f"invalid body_regex '{pattern[:30]}': {e}")

    # Structural comparison avoids relying on application-specific profile
    # wording. The reference is a prior HTTP step in this same execution.
    if "body_differs_from" in expect:
        spec = expect["body_differs_from"]
        reference = None
        if isinstance(spec, dict):
            step_index = spec.get("step")
            if isinstance(step_index, int) and step_index > 0 and prior_responses:
                reference_index = step_index - 1
                if reference_index < len(prior_responses):
                    reference = prior_responses[reference_index]
        this = reference is not None and response.text != reference.text
        ok &= this
        step_label = spec.get("step") if isinstance(spec, dict) else spec
        reasons.append(f"body_differs_from step {step_label}:{this}")

    if "body_differs_from_unauthenticated" in expect:
        reference = step.get("_unauthenticated_response")
        this = (
            reference is not None
            and hasattr(reference, "status_code")
            and hasattr(reference, "text")
            and 100 <= reference.status_code < 500
            and reference.status_code != 429
            and response.status_code == 200
            and reference.text != response.text
        )
        ok &= this
        reasons.append(f"body_differs_from_unauthenticated:{this}")

    # 4. JSON path check
    if "json_has" in expect:
        body = _response_json(response)
        this = body is not None and _dig(body, expect["json_has"]) is not None
        ok &= this
        reasons.append(f"json_has '{expect['json_has']}':{this}")

    if "json_equals" in expect:
        body = _response_json(response)
        for path, expected in expect["json_equals"].items():
            actual = _dig(body, path)
            this = actual is not None and type(actual) is type(expected) and actual == expected
            ok &= this
            reasons.append(f"json_equals '{path}':{this}")

    # 5. Header assertions
    if "header_has" in expect:
        for h_name, h_expected in expect["header_has"].items():
            actual = _get_header_ci(response.headers, h_name)
            if h_expected is True or h_expected == "*":
                this = actual is not None
            elif actual is None:
                this = False
            else:
                this = str(h_expected).lower() in actual.lower()
            ok &= this
            reasons.append(f"header '{h_name}' contains '{h_expected}':{this}")

    if "header_does_not_contain" in expect:
        for h_name, forbidden in expect["header_does_not_contain"].items():
            values = forbidden if isinstance(forbidden, (list, tuple, set)) else [forbidden]
            actual = _get_header_ci(response.headers, h_name)
            for needle in values:
                this = actual is None or str(needle).lower() not in actual.lower()
                ok &= this
                reasons.append(f"header '{h_name}' does_not_contain '{needle}':{this}")

    if "header_matches" in expect:
        for h_name, h_pattern in expect["header_matches"].items():
            actual = _get_header_ci(response.headers, h_name)
            if actual is None:
                this = False
            else:
                try:
                    this = re.search(str(h_pattern), actual) is not None
                except re.error:
                    this = False
            ok &= this
            reasons.append(f"header '{h_name}' matches '{h_pattern}':{this}")

    if not reasons:  # empty expect dict -> fall back to 2xx
        ok = 200 <= response.status_code < 300
        reasons.append(f"status {response.status_code} (wanted 2xx)")

    return bool(ok), ", ".join(reasons)


def _assertion_records(response: requests.Response, step: dict,
                       prior_responses: list[requests.Response] | None = None) -> list[dict]:
    """Record assertion names, outcomes, and strength without response content."""
    expect = step.get("expect")
    if not isinstance(expect, dict):
        return [{"name": "status_2xx", "passed": 200 <= response.status_code < 300,
                 "strength": "weak"}]
    records = []
    for name, expected in expect.items():
        if name == "status":
            passed = response.status_code == expected
        elif name == "status_in":
            passed = response.status_code in expected
        elif name == "body_contains":
            passed = str(expected).casefold() in response.text.casefold()
        elif name == "body_does_not_contain":
            values = expected if isinstance(expected, (list, tuple, set)) else [expected]
            passed = all(str(value).casefold() not in response.text.casefold() for value in values)
        elif name == "body_regex":
            try:
                passed = re.search(str(expected), response.text) is not None
            except re.error:
                passed = False
        elif name == "body_differs_from":
            reference = None
            if isinstance(expected, dict):
                step_index = expected.get("step")
                if isinstance(step_index, int) and step_index > 0 and prior_responses:
                    reference_index = step_index - 1
                    if reference_index < len(prior_responses):
                        reference = prior_responses[reference_index]
            passed = reference is not None and response.text != reference.text
        elif name == "body_differs_from_unauthenticated":
            reference = step.get("_unauthenticated_response")
            passed = (
                reference is not None
                and hasattr(reference, "status_code")
                and hasattr(reference, "text")
                and 100 <= reference.status_code < 500
                and reference.status_code != 429
                and response.status_code == 200
                and reference.text != response.text
            )
        elif name == "json_has":
            passed = _dig(_response_json(response), expected) is not None
        elif name == "json_equals":
            body = _response_json(response)
            passed = all(_dig(body, path) is not None and type(_dig(body, path)) is type(value)
                         and _dig(body, path) == value for path, value in expected.items())
        elif name == "header_has":
            passed = all(
                actual is not None
                if value is True or value == "*"
                else actual is not None and str(value).casefold() in actual.casefold()
                for key, value in expected.items()
                for actual in [_get_header_ci(response.headers, key)]
            )
        elif name == "header_does_not_contain":
            passed = all(_get_header_ci(response.headers, key) is None or
                         all(str(value).casefold() not in str(_get_header_ci(response.headers, key)).casefold()
                             for value in (values if isinstance(values, (list, tuple, set)) else [values]))
                         for key, values in expected.items())
        elif name == "header_matches":
            try:
                passed = all(
                    _get_header_ci(response.headers, key) is not None
                    and re.search(
                        str(pattern),
                        str(_get_header_ci(response.headers, key)),
                    ) is not None
                    for key, pattern in expected.items()
                )
            except re.error:
                passed = False
        else:
            continue
        records.append({"name": name, "passed": bool(passed),
                        "strength": assertion_strength(name, expected)})
    return records


def _extract_variables(response: requests.Response, raw_step: dict,
                       context: dict, session: requests.Session) -> None:
    """Extracts values from JSON, HTML/regex, headers, or cookies into context."""
    # 1. JSON dot-path extraction
    for name, path in (raw_step.get("extract") or {}).items():
        body_json = _response_json(response)
        val = _dig(body_json, path) if body_json is not None else None
        if val is None:
            print(f"[validation] WARN — could not extract JSON '{name}' from '{path}'")
        else:
            context[name] = val
            print(f"[validation] extracted JSON field {name}")

    # 2. Regex extraction from response text (HTML/plain text/XML)
    for name, pattern in (raw_step.get("extract_regex") or {}).items():
        try:
            m = re.search(pattern, response.text)
            if m:
                val = m.group(1) if m.groups() else m.group(0)
                context[name] = val
                print(f"[validation] extracted field {name}")
            else:
                print(f"[validation] WARN — regex '{pattern}' did not match in response")
        except re.error as e:
            print(f"[validation] WARN — invalid regex pattern '{pattern}': {e}")

    # 3. Header extraction
    for name, spec in (raw_step.get("extract_header") or {}).items():
        if isinstance(spec, dict):
            h_name = spec.get("header", "")
            h_pattern = spec.get("regex")
        else:
            h_name = str(spec)
            h_pattern = None

        h_val = _get_header_ci(response.headers, h_name)
        if h_val is None:
            print(f"[validation] WARN — header '{h_name}' not found in response")
            continue

        if h_pattern:
            m = re.search(h_pattern, h_val)
            val = m.group(1) if (m and m.groups()) else (m.group(0) if m else None)
        else:
            val = h_val

        if val is not None:
            context[name] = val
            print(f"[validation] extracted header {name}")
        else:
            print(f"[validation] WARN — could not extract from header '{h_name}'")

    # 4. Cookie extraction
    for name, cookie_name in (raw_step.get("extract_cookie") or {}).items():
        val = response.cookies.get(cookie_name) or session.cookies.get(cookie_name)
        if val is not None:
            context[name] = val
            print(f"[validation] extracted cookie {name}")
        else:
            print(f"[validation] WARN — cookie '{cookie_name}' not found in response/session")


def _run_forge_step(i: int, raw_step: dict, context: dict) -> bool:
    """Handle a non-HTTP `action: forge_jwt` step: forge a token and bind it
    into context for later steps to reference as {{<bind>}}. Returns success."""
    from validation import jwt_forge  # lazy: keeps PyJWT optional for import

    step = _substitute(raw_step, context)
    strategy = step.get("strategy", "none")
    bind = step.get("bind", "forged_token")
    source = step.get("source")

    # If source is still an un-substituted template placeholder (e.g. {{token}}),
    # then the preceding step failed to extract the token.
    if source and (isinstance(source, str) and (source.startswith("{{") or source == "None")):
        print(f"[validation] step {i} forge_jwt FAILED — source token '{source}' "
              f"was not extracted by prior steps")
        return False

    try:
        if source:
            token = jwt_forge.forge_from_token(
                source, step.get("overrides") or {}, strategy,
                secret=step.get("secret"), private_key=step.get("private_key"))
        else:
            token = jwt_forge.forge(
                step.get("claims") or {"email": "admin@target.local", "role": "admin", "data": {"email": "admin@target.local", "role": "admin"}},
                strategy,
                secret=step.get("secret"), private_key=step.get("private_key"))
    except Exception as e:
        print(f"[validation] step {i} forge_jwt FAILED — {e}")
        return False

    context[bind] = token
    context.setdefault("_last_action", "forge_jwt")
    print(f"[validation] step {i} completed local action")
    return True


def _run_upload_variants(i: int, step: dict, base_url: str, session: requests.Session,
                         timeout: int, verify_ssl: bool, evidence: list[dict],
                         context: dict) -> tuple[bool, dict]:
    """Try the bounded upload-family variants and verify a returned canary."""
    upload_path = step.get("path", "/upload")
    field = str(step.get("field", "file"))
    variants = step.get("variants") or []
    rejection_terms = tuple(str(item).casefold() for item in (
        "invalid", "rejected", "not allowed", "denied", "error",
        "file type", "only jpg", "only png", "only gif", "not an image",
    ))
    rejected_count = 0
    baseline_path = None
    source_path = None

    for variant in variants:
        filename = str(variant.get("filename", "canary.bin"))
        if variant.get("content_base64"):
            content = base64.b64decode(str(variant["content_base64"]))
        else:
            content = str(variant.get("content", "")).encode("utf-8")
        content_type = str(variant.get("content_type", "application/octet-stream"))
        marker = str(variant.get("marker", ""))
        post_url = _normalize_target_url(upload_path, base_url)
        try:
            response = session.request(
                "POST", post_url,
                files={field: (filename, content, content_type)},
                timeout=timeout, verify=verify_ssl,
            )
        except requests.RequestException as exc:
            evidence.append({"ok": False, "error": "transport", "reason": str(exc),
                             "variant": filename})
            continue

        rejected = any(term in response.text.casefold() for term in rejection_terms)
        evidence.append({
            "method": "POST", "url": post_url, "status_code": response.status_code,
            "ok": 200 <= response.status_code < 300 and not rejected,
            "reason": f"variant={filename}; rejected={rejected}",
            "variant": filename,
            "headers": {str(k): str(v) for k, v in response.headers.items()},
            "body_preview": response.text[:1000],
            "discovered_references": extract_response_references(response.text, post_url),
            "flag_pattern": contains_flag_pattern(response.text),
            "assertions": [{"name": "status_2xx",
                            "passed": 200 <= response.status_code < 300 and not rejected,
                            "strength": "weak"}],
        })
        if rejected or response.status_code < 200 or response.status_code >= 300:
            if rejected:
                rejected_count += 1
            continue

        disclosed = re.findall(
            r"(?i)/(?:uploads?|images?|files?)/[A-Za-z0-9._~/%+:-]+",
            response.text,
        )
        candidates = disclosed + [
            f"/images/{filename}", f"/uploads/{filename}", f"/files/{filename}",
        ]
        seen = set()
        for candidate in candidates:
            if candidate in seen:
                continue
            seen.add(candidate)
            get_url = _normalize_target_url(candidate, base_url)
            try:
                fetched = session.request("GET", get_url, timeout=timeout, verify=verify_ssl)
            except requests.RequestException as exc:
                evidence.append({"ok": False, "error": "transport", "reason": str(exc),
                                 "variant": filename, "url": get_url})
                continue
            source_returned = "<?php" in fetched.text.casefold() or "?>" in fetched.text
            marker_found = bool(marker) and marker in fetched.text and not source_returned
            if fetched.status_code == 200 and not source_returned and filename == "canary.jpg":
                baseline_path = get_url
            if fetched.status_code == 200 and source_returned and source_path is None:
                source_path = get_url
            evidence.append({
                "method": "GET", "url": get_url, "status_code": fetched.status_code,
                "ok": marker_found,
                "reason": (
                    f"variant={filename}; marker_found={marker_found}; "
                    f"source_returned={source_returned}"
                ),
                "variant": filename,
                "headers": {str(k): str(v) for k, v in fetched.headers.items()},
                "body_preview": fetched.text[:1000],
                "discovered_references": extract_response_references(fetched.text, get_url),
                "flag_pattern": contains_flag_pattern(fetched.text),
                "confirmation_ok": marker_found,
                "assertions": [{"name": "body_contains", "passed": marker_found,
                                "strength": assertion_strength("body_contains", marker)}],
            })
            if marker_found:
                context["uploaded_path"] = candidate
                return True, context

    if source_path:
        summary = (
            f"{source_path} stored PHP source and returned it without execution; "
            f"filter bypass reached storage, PHP execution not confirmed; "
            f"{rejected_count} variants rejected"
        )
    elif baseline_path:
        summary = (
            f"Baseline canary stored and retrieved at {baseline_path}; "
            f"no executable canary confirmed; {rejected_count} variants rejected"
        )
    else:
        summary = f"No upload variant reached a retrievable stored file; {rejected_count} variants rejected"
    evidence.append({"ok": False, "reason": summary, "upload_summary": True})
    return False, context


def _has_confirmation_evidence(expect) -> bool:
    """Require an explicit exact-value assertion for final-effect confirmation.

    Ordinary status checks, field existence and absence of error text remain
    useful step assertions, but cannot establish the claimed outcome alone.
    """
    if not isinstance(expect, dict):
        return False
    values = expect.get("json_equals")
    return isinstance(values, dict) and bool(values) and all(
        isinstance(path, str) and bool(path) and value is not None
        for path, value in values.items()
    )


def _run_steps(steps: list[dict], base_url: str, session: requests.Session,
               timeout: int = 10, verify_ssl: bool | None = None,
               evidence: list[dict] | None = None,
               initial_context: dict | None = None,
               redact_values: list[str] | tuple[str, ...] | None = None,
               scope: ScopeContract | None = None) -> tuple[bool, dict]:
    """Execute a list of steps sequentially. Returns (success, context_dict).
    Handles JSON vs Form encoding, header assertions, and multi-modal variable extraction."""
    context = dict(initial_context or {})
    if evidence is None:
        evidence = []

    if not steps:
        return False, context

    prior_responses: list[requests.Response] = []

    if verify_ssl is None:
        # Keep later validation requests consistent with the verified recon preflight.
        verify_ssl = os.getenv("REQUESTS_VERIFY", "true").strip().lower() not in ("false", "0", "no")

    for i, raw_step in enumerate(steps, 1):
        if raw_step.get("action") == "any_of":
            alternatives = raw_step.get("alternatives", [])
            matched = False
            for alternative in alternatives:
                # Alternatives are read-only probes. Failed branches cannot bind variables.
                if alternative.get("action") or alternative.get("method", "GET").upper() not in ("GET", "HEAD"):
                    evidence.append({"ok": False, "reason": "Alternatives require GET or HEAD probes"})
                    return False, context
                cookies_before = session.cookies.copy()
                matched, branch_context = _run_steps(
                    [alternative], base_url, session, timeout, verify_ssl,
                    evidence=evidence, initial_context=context,
                    redact_values=redact_values, scope=scope,
                )
                if matched:
                    context = branch_context
                    break
                session.cookies = cookies_before
            if not matched:
                return False, context
            continue
        if raw_step.get("action") == "forge_jwt":
            if not _run_forge_step(i, raw_step, context):
                evidence.append({"ok": False, "error": "action", "reason": "JWT forge failed"})
                return False, context
            evidence.append({"ok": True, "action": "forge_jwt", "reason": "JWT candidate created"})
            continue
        if raw_step.get("action") == "upload_variants":
            ok, context = _run_upload_variants(
                i, raw_step, base_url, session, timeout, verify_ssl,
                evidence, context,
            )
            if not ok:
                print(f"[validation] step {i} upload variants exhausted")
                return False, context
            print(f"[validation] step {i} upload variant confirmed")
            continue

        step = _substitute(raw_step, context)
        path_from = raw_step.get("path_from")
        if path_from and context.get(path_from):
            step["path"] = context[path_from]
        unresolved = _unresolved_variables(step)
        if unresolved:
            names = ", ".join(sorted(unresolved))
            reason = f"required variables not bound: {names}"
            evidence.append({"ok": False, "error": "dependency", "reason": reason})
            print(f"[validation] step {i} FAILED — {reason}")
            return False, context
        url = _normalize_target_url(step.get("path", "/"), base_url)
        method = step.get("method", "GET").upper()
        headers = dict(step.get("headers") or {})
        body = step.get("body")

        kwargs = {"headers": headers, "timeout": timeout, "verify": verify_ssl}

        # Query parameters
        if step.get("params"):
            kwargs["params"] = step["params"]

        # Determine body formatting (Form vs JSON)
        is_form = (
            step.get("body_format") == "form"
            or "application/x-www-form-urlencoded" in _get_header_ci(headers, "Content-Type", default="")
            or "multipart/form-data" in _get_header_ci(headers, "Content-Type", default="")
        )
        is_urlencoded_form = (
            step.get("body_format") == "form"
            or "application/x-www-form-urlencoded" in _get_header_ci(headers, "Content-Type", default="")
        ) and "multipart/form-data" not in _get_header_ci(headers, "Content-Type", default="")

        if body is not None:
            if is_form:
                # Make the wire representation explicit for URL-encoded forms.
                # ``requests`` accepts a mapping here, but serializing it first
                # keeps JSON booleans/integers from being mistaken for a JSON
                # body and gives the application the exact key=value strings a
                # browser form would submit.
                if is_urlencoded_form and isinstance(body, (Mapping, list, tuple)):
                    kwargs["data"] = urllib.parse.urlencode(body, doseq=True)
                else:
                    kwargs["data"] = body
            elif isinstance(body, (dict, list)):
                kwargs["json"] = body
            else:
                kwargs["data"] = body

        # Multipart upload steps use a structured, bounded file description:
        # {field: {filename, content, content_type}}. The content is supplied
        # by the workflow and is never inferred from a target response.
        if isinstance(step.get("files"), Mapping):
            multipart = {}
            for field, spec in step["files"].items():
                if isinstance(spec, Mapping):
                    filename = str(spec.get("filename") or "upload.bin")
                    content = spec.get("content", b"")
                    if isinstance(content, str):
                        content = content.encode("utf-8")
                    elif not isinstance(content, (bytes, bytearray)):
                        content = str(content).encode("utf-8")
                    content_type = str(spec.get("content_type") or "application/octet-stream")
                    multipart[str(field)] = (filename, content, content_type)
                elif isinstance(spec, (tuple, list)):
                    multipart[str(field)] = tuple(spec)
            if multipart:
                # Let requests generate the boundary. A caller supplied
                # `Content-Type: multipart/form-data` header without a
                # boundary makes PHP report "Missing boundary" and drops the
                # upload. The `files=` argument owns this header.
                for header_name in list(headers):
                    if header_name.lower() == "content-type":
                        headers.pop(header_name, None)
                kwargs["files"] = multipart

        # Redirect handling:
        # If step expects a 3xx status code or tests redirect headers, don't follow redirect
        expect = step.get("expect") or {}
        expects_redirect = (
            expect.get("status") in (301, 302, 303, 307, 308)
            or any(s in (301, 302, 303, 307, 308) for s in expect.get("status_in", []))
            or "location" in [k.lower() for k in (expect.get("header_has") or {}).keys()]
        )
        if step.get("allow_redirects") is not None:
            kwargs["allow_redirects"] = bool(step["allow_redirects"])
        elif expects_redirect:
            kwargs["allow_redirects"] = False

        # Fetch the same resource without the authenticated session before
        # making the current request. This avoids treating a login redirect
        # body as an authentication baseline and keeps the comparison generic.
        if (expect.get("body_differs_from_unauthenticated")
                and method not in {"GET", "HEAD"}):
            reason = "body_differs_from_unauthenticated requires a GET or HEAD step"
            evidence.append({"ok": False, "error": "dependency", "reason": reason})
            print(f"[validation] step {i} FAILED — {reason}")
            return False, context
        if expect.get("body_differs_from_unauthenticated"):
            baseline_scope = scope or ScopeContract.for_target(base_url)
            baseline_headers = {
                key: value for key, value in headers.items()
                if str(key).lower() not in {
                    "authorization", "cookie", "proxy-authorization",
                    "x-api-key", "x-auth-token",
                }
            }
            baseline_kwargs = {
                "headers": baseline_headers,
                "timeout": timeout,
                "verify": verify_ssl,
                "allow_redirects": False,
            }
            if step.get("params"):
                baseline_kwargs["params"] = step["params"]
            try:
                with scoped_session(baseline_scope, "validator_unauthenticated_baseline") as baseline_session:
                    baseline_response = baseline_session.request(method, url, **baseline_kwargs)
            except requests.RequestException as exc:
                reason = f"unauthenticated baseline unavailable: {exc}"
                evidence.append({"ok": False, "error": "transport", "reason": reason})
                print(f"[validation] step {i} FAILED — {reason}")
                return False, context
            step["_unauthenticated_response"] = baseline_response
            evidence.append({
                "method": method,
                "url": url,
                "status_code": baseline_response.status_code,
                "ok": 100 <= baseline_response.status_code < 500 and baseline_response.status_code != 429,
                "reason": "unauthenticated same-resource baseline",
                "baseline": True,
                "headers": _redact_values(
                    {str(k): str(v) for k, v in baseline_response.headers.items()},
                    redact_values or (),
                ),
                "body_length": len(baseline_response.text),
            })

        try:
            response = session.request(method, url, **kwargs)
        except requests.RequestException as e:
            print(f"[validation] step {i} request failed: {e}")
            evidence.append({"ok": False, "reason": str(e), "error": "transport"})
            return False, context

        ok, reason = _check_expect(response, step, prior_responses)
        evidence.append({
            "method": method,
            "url": url,
            "status_code": response.status_code,
            "ok": ok,
            "reason": reason,
            "headers": _redact_values({str(k): str(v) for k, v in response.headers.items()}, redact_values or ()),
            "body_preview": _redact_values(response.text[:1000], redact_values or ()),
            # Keep structured discovery metadata rather than persisting the
            # entire response body. This allows later reasoning to see routes
            # and flag-shaped values beyond the preview boundary.
            "discovered_references": _redact_values(
                extract_response_references(response.text, url), redact_values or ()
            ),
            "flag_pattern": contains_flag_pattern(response.text),
            "assertions": _assertion_records(response, step, prior_responses),
        })
        if "_unauthenticated_response" in step:
            baseline = step["_unauthenticated_response"]
            evidence[-1]["unauthenticated_baseline"] = {
                "status_code": baseline.status_code,
                "body_length": len(baseline.text),
            }
        if _has_confirmation_evidence(step.get("confirm")):
            confirmation_ok, confirmation_reason = _check_expect(response, {"expect": step["confirm"]})
            confirmation_assertions = _assertion_records(
                response, {"expect": step["confirm"]}
            )
            evidence[-1].update(
                confirmation_ok=confirmation_ok,
                confirmation_reason=confirmation_reason,
                confirmation_assertions=confirmation_assertions,
            )
        if not ok:
            print(f"[validation] step {i} FAILED — {method} {url} → {reason}")
            return False, context
        print(f"[validation] step {i} OK — {method} {url} → {reason}")

        # Extract values for downstream steps across JSON, regex, headers, cookies
        _extract_variables(response, raw_step, context, session)
        prior_responses.append(response)

    return True, context


def validate_hypothesis(hypothesis: Hypothesis, base_url: str,
                        timeout: int = 10,
                        initial_headers: dict | None = None,
                        initial_cookies: dict | None = None,
                        verify_ssl: bool | None = None,
                        scope: ScopeContract | None = None,
                        lab_oracle=None) -> bool:
    """Executes each step in order using a shared session, substituting
    extracted variables as it goes. Sets hypothesis.validated and returns it."""
    hypothesis.validated = False
    hypothesis.status = "pending"
    hypothesis.validation_reason = ""
    hypothesis.extracted_context = {}
    hypothesis.evidence = []
    hypothesis.oracle_evidence = []
    runtime_secrets = dict(hypothesis.runtime_secrets or {})
    hypothesis.runtime_secrets.clear()
    if not hypothesis.steps:
        hypothesis.status = "inconclusive"
        hypothesis.validation_reason = "No executable steps"
        return False

    scope = scope or ScopeContract.for_target(base_url)
    with scoped_session(scope, "validator") as session:
        if initial_headers:
            session.headers.update(initial_headers)
        if initial_cookies:
            session.cookies.update(initial_cookies)
        success, context = _run_steps(
            hypothesis.steps, base_url, session, timeout=timeout, verify_ssl=verify_ssl,
            evidence=hypothesis.evidence,
            initial_context=runtime_secrets,
            redact_values=list(runtime_secrets.values()),
            scope=scope,
        )
        hypothesis.extracted_context = {
            key: value for key, value in context.items() if key not in runtime_secrets
        }
        if lab_oracle is not None:
            oracle_match = lab_oracle.adjudicate_hypothesis(hypothesis, context)
            hypothesis.extracted_context = {
                key: value for key, value in context.items() if key not in runtime_secrets
            }
            if oracle_match:
                return True
        if not success:
            transient_error = any(item.get("error") in ("transport", "dependency")
                                   for item in hypothesis.evidence)
            hypothesis.status = "inconclusive" if transient_error else "failed"
            if transient_error:
                detail = next((item.get("reason") for item in hypothesis.evidence
                               if item.get("error") in ("transport", "dependency")), "")
                hypothesis.validation_reason = f"Request or dependency was unavailable: {detail}"
            else:
                hypothesis.validation_reason = "Step assertions failed"
            return False

        if lab_oracle is not None:
            # With an oracle configured, only a mapped seeded-canary match may
            # set confirmed. A passing response assertion remains an observation.
            return False

        # These families currently have probes only. Their claimed final effects
        # require dedicated execution/verification support beyond this executor.
        probe_only = {
            "python_eval_to_rce": "Bounded arithmetic evaluation observed; OS command execution remains unverified",
            "ssti_to_rce": "Template probe matched; command execution remains unverified",
            "insecure_deserialization_to_rce": "Deserialization probe completed; command execution remains unverified",
            "race_condition_to_privilege": "Sequential baseline completed; concurrent state change remains unverified",
            "file_upload_to_rce": "Benign upload acceptance observed; server-side execution remains unverified",
        }
        confirmation = hypothesis.steps[-1].get("confirm")
        if hypothesis.chain_type in probe_only:
            hypothesis.status = "observed"
            hypothesis.validation_reason = probe_only[hypothesis.chain_type]
            return False
        if hypothesis.steps[-1].get("action") or not _has_confirmation_evidence(confirmation):
            hypothesis.status = "observed"
            hypothesis.validation_reason = "Steps completed without an explicit final-effect confirmation assertion"
            return False

        # Confirmation is evaluated against the final HTTP response captured by
        # the executor, independently of ordinary step status expectations.
        final_evidence = hypothesis.evidence[-1]
        if not final_evidence.get("confirmation_ok", False):
            hypothesis.status = "suspected"
            hypothesis.validation_reason = "Final-effect confirmation assertion failed"
            return False

    hypothesis.validated = True
    hypothesis.status = "confirmed"
    hypothesis.validation_reason = "Explicit final-effect assertions passed"
    return True


def validate_all(hypotheses: list[Hypothesis], base_url: str,
                 initial_headers: dict | None = None,
                 initial_cookies: dict | None = None,
                 verify_ssl: bool | None = None,
                 scope: ScopeContract | None = None,
                 lab_oracle=None) -> list[Hypothesis]:
    """Validates every hypothesis using try-primary, fallback-on-failure strategy.
    Accepts initial_headers / initial_cookies (e.g. from authenticated session/CLI)."""
    confirmed = []
    for h in hypotheses:
        if scope is not None and scope.kill_switch_active:
            h.runtime_secrets.clear()
            h.validated = False
            h.status = "inconclusive"
            h.validation_reason = "Scope kill switch is active; validation was skipped"
            h.evidence.append({"ok": False, "error": "scope",
                               "reason": "Scope kill switch is active; no request was sent"})
            continue
        print(f"\n[validation] Testing chain: {h.chain_type}")
        print(f"[validation] Source: {h.source} | "
              f"Confidence: {h.confidence:.2f} | "
              f"Primary steps: {len(h.steps)} | "
              f"Backup steps: {len(h.fallback_steps)}")
        print(f"[validation] Reasoning: {h.reasoning[:120]}…")
        runtime_secrets = dict(h.runtime_secrets or {})

        extra_kwargs = {}
        if initial_headers:
            extra_kwargs["initial_headers"] = initial_headers
        if initial_cookies:
            extra_kwargs["initial_cookies"] = initial_cookies
        if verify_ssl is not None:
            extra_kwargs["verify_ssl"] = verify_ssl
        if scope is not None:
            extra_kwargs["scope"] = scope
        if lab_oracle is not None:
            extra_kwargs["lab_oracle"] = lab_oracle

        # ── Attempt 1: primary steps ──
        print(f"[validation] Attempt 1 ({h.source} steps):")
        if validate_hypothesis(h, base_url, **extra_kwargs):
            reason = ("signed lab oracle" if h.oracle_evidence else f"{h.source} steps")
            print(f"[validation] ✓ {h.chain_type} confirmed via {reason}")
            confirmed.append(h)
            continue

        if scope is not None and scope.kill_switch_active:
            h.status = "inconclusive"
            h.validation_reason = "Scope kill switch is active; fallback validation was skipped"
            continue

        # ── Attempt 2: fallback steps (if available) ──
        if h.fallback_steps:
            alt_source = "fallback" if h.source in ("llm", "rag") else "llm"
            print(f"[validation] Primary steps failed. "
                  f"Attempting {alt_source} steps as backup…")

            # Create a fresh hypothesis with the backup steps
            h_backup = Hypothesis(
                chain_type=h.chain_type,
                findings_used=h.findings_used,
                reasoning=h.reasoning,
                steps=h.fallback_steps,
                confidence=h.confidence,
                source=f"{h.source}+fallback" if h.source != "fallback" else "fallback+llm",
                runtime_secrets=dict(runtime_secrets),
            )
            if validate_hypothesis(h_backup, base_url, **extra_kwargs):
                reason = ("signed lab oracle" if h_backup.oracle_evidence
                          else f"{alt_source} backup steps")
                print(f"[validation] ✓ {h.chain_type} confirmed via "
                      f"{reason}")
                # Update the original hypothesis to reflect the successful path
                h.steps = h.fallback_steps
                h.validated = True
                h.source = h_backup.source
                h.extracted_context = h_backup.extracted_context
                h.status = h_backup.status
                h.validation_reason = h_backup.validation_reason
                h.evidence.extend(h_backup.evidence)
                h.oracle_evidence = h_backup.oracle_evidence
                confirmed.append(h)
                continue

            h.evidence.extend(h_backup.evidence)
            h.oracle_evidence.extend(h_backup.oracle_evidence)
            if h.status in ("failed", "inconclusive", "pending") and h_backup.status in ("observed", "suspected"):
                h.status = h_backup.status
                h.validation_reason = h_backup.validation_reason
                h.extracted_context = h_backup.extracted_context
            print(f"[validation] ✗ {h.chain_type} — both primary and "
                  f"backup steps failed")
        else:
            print(f"[validation] ✗ {h.chain_type} — no backup steps available")

    return confirmed
