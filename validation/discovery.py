"""Small, deterministic discovery helpers for HTTP response evidence.

This module deliberately only extracts references already present in a response.
It does not crawl, submit forms, or infer that a discovered route is vulnerable.
"""

from __future__ import annotations

from html import unescape
from html.parser import HTMLParser
import json
import re
from urllib.parse import urldefrag, urljoin, urlsplit


_FLAG_PATTERN = re.compile(
    r"\b(?:picoCTF|CTF|FLAG|HTB|THM|DUCTF|uiuctf|lactf|buckeye)\{[^}\r\n]{1,200}\}",
    re.IGNORECASE,
)

_FETCH_RE = re.compile(
    r"\bfetch\s*\(\s*(['\"])(?P<ref>[^'\"]+)\1(?P<tail>[\s\S]{0,400}?)\)",
    re.IGNORECASE,
)
_AXIOS_RE = re.compile(
    r"\baxios\.(?P<method>get|post|put|patch|delete|head)\s*\(\s*(['\"])(?P<ref>[^'\"]+)\2",
    re.IGNORECASE,
)
_XHR_RE = re.compile(
    r"\.open\s*\(\s*(['\"])(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD)\1\s*,\s*(['\"])(?P<ref>[^'\"]+)\3",
    re.IGNORECASE,
)
_HTTP_CLIENT_RE = re.compile(
    r"\b(?:this\.)?(?:http|httpClient)\s*\.\s*"
    r"(?P<method>get|post|put|patch|delete|head)\s*\(\s*(?P<args>[^)]{0,1200})\)",
    re.IGNORECASE,
)
_API_ROUTE_LITERAL_RE = re.compile(
    r"(?P<quote>['\"`])(?P<ref>/(?:api|rest|profile)(?:/[A-Za-z0-9._~!$&()*+,;=:@%?-]+)*)"
    r"(?P=quote)",
    re.IGNORECASE,
)


def contains_flag_pattern(body: str) -> bool:
    """Return whether a response contains a recognizable flag-shaped value."""
    return bool(body and _FLAG_PATTERN.search(body))


def json_top_level_keys(body: str, *, limit: int = 50) -> list[str]:
    """Return only safe JSON object key names, never response values.

    Response bodies may contain credentials or personal data. This helper is
    deliberately structural: malformed/truncated JSON yields no keys, and
    unusual key names are omitted rather than copied into saved findings.
    """
    if not isinstance(body, str) or not body or len(body) > 131072 or limit <= 0:
        return []
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    if not isinstance(parsed, dict):
        return []
    safe = {
        key for key in parsed
        if isinstance(key, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", key)
    }
    return sorted(safe)[:limit]


class _ReferenceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.references: list[dict] = []
        self.comments: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {str(key).lower(): value for key, value in attrs}
        tag = tag.lower()
        if tag == "form":
            self._form = {
                "kind": "form",
                "method": str(values.get("method") or "GET").upper(),
                "ref": values.get("action") or "",
                "enctype": str(values.get("enctype") or "").lower(),
                "input_names": [],
                "file_input_names": [],
            }
            self.references.append(self._form)
        elif tag == "input" and self._form is not None and values.get("name"):
            name = str(values["name"])
            self._form["input_names"].append(name)
            if str(values.get("type") or "text").lower() == "file":
                self._form["file_input_names"].append(name)
        elif tag == "textarea" and self._form is not None and values.get("name"):
            self._form["input_names"].append(str(values["name"]))
        elif tag == "a" and values.get("href"):
            self.references.append({"kind": "link", "ref": values["href"]})
        elif tag == "script" and values.get("src"):
            self.references.append({"kind": "script", "ref": values["src"]})
        elif tag == "link" and values.get("href"):
            self.references.append({"kind": "stylesheet", "ref": values["href"]})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._form = None

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


def _same_origin(url: str, page_url: str) -> bool:
    target = urlsplit(url)
    page = urlsplit(page_url)
    return target.scheme in {"http", "https"} and target.netloc == page.netloc


def _script_requests(body: str, page_url: str) -> list[dict]:
    """Extract same-origin request targets from inline JavaScript text.

    This is intentionally a small parser for explicit URL literals. It does
    not execute JavaScript, resolve variables, or infer a vulnerability.
    """
    found = []
    for match in _FETCH_RE.finditer(body):
        method_match = re.search(r"\bmethod\s*:\s*['\"]([A-Za-z]+)['\"]", match.group("tail"), re.I)
        content_match = re.search(
            r"['\"]content-type['\"]\s*:\s*['\"]([^'\"]+)['\"]",
            match.group("tail"), re.I,
        )
        body_match = re.search(r"\bbody\s*:\s*JSON\.stringify\s*\(\s*([A-Za-z_$][\w$]*)",
                               match.group("tail"), re.I)
        found.append({
            "method": method_match.group(1).upper() if method_match else "GET",
            "ref": match.group("ref"),
            "content_type": content_match.group(1).lower() if content_match else None,
            "body_variable": body_match.group(1) if body_match else None,
        })
    for match in _AXIOS_RE.finditer(body):
        found.append({"method": match.group("method").upper(), "ref": match.group("ref"),
                      "content_type": None, "body_variable": None})
    for match in _XHR_RE.finditer(body):
        found.append({"method": match.group("method").upper(), "ref": match.group("ref"),
                      "content_type": None, "body_variable": None})
    # Angular HttpClient and similar wrappers often construct their base URL
    # separately, for example `this.http.post(this.host + `/rest/user/login`, body)`.
    # The explicit HTTP method plus a same-call API path literal is route
    # evidence; the bundle body is never executed.
    for match in _HTTP_CLIENT_RE.finditer(body):
        route_match = _API_ROUTE_LITERAL_RE.search(match.group("args"))
        if route_match:
            found.append({"method": match.group("method").upper(),
                          "ref": route_match.group("ref"),
                          "content_type": None, "body_variable": None})

    results = []
    seen = set()
    for item in found:
        method = item["method"]
        ref = item["ref"]
        ref = str(ref).strip()
        if not ref or ref.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
            continue
        absolute, _fragment = urldefrag(urljoin(page_url, ref))
        if not _same_origin(absolute, page_url):
            continue
        body_fields = []
        variable = item.get("body_variable")
        if variable:
            object_match = re.search(
                rf"\b(?:const|let|var)\s+{re.escape(variable)}\s*=\s*\{{(?P<body>[^}}]{{0,1200}})\}}",
                body, re.I,
            )
            if object_match:
                body_fields = re.findall(
                    r"(?:^|,)\s*([A-Za-z_$][\w$]*)\s*:", object_match.group("body")
                )
        key = (method, absolute, item.get("content_type"), tuple(body_fields))
        if key in seen:
            continue
        seen.add(key)
        record = {"kind": "script_request", "url": absolute, "method": method}
        content_type = item.get("content_type")
        if content_type:
            record["content_type"] = content_type
        if content_type == "application/json" or variable:
            record["body_shape"] = "json"
        if body_fields:
            record["body_fields"] = body_fields
        results.append(record)
    return results


def extract_response_references(body: str, page_url: str, *, limit: int = 100) -> list[dict]:
    """Extract same-origin navigable references from an HTML response.

    Relative references are resolved against ``page_url``. External, fragment-
    only, javascript, data, and mailto references are omitted. Results are
    de-duplicated while preserving document order and are bounded by ``limit``.
    """
    if not body or not page_url or limit <= 0:
        return []
    parser = _ReferenceParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:
        # Malformed HTML is common in live responses; keep usable references
        # parsed before the malformed fragment rather than failing validation.
        pass

    results: list[dict] = []
    seen: set[tuple] = set()
    for item in parser.references:
        ref = str(item.get("ref") or "").strip()
        kind = str(item.get("kind") or "link")
        # An action-less form submits back to the current document.
        if kind == "form" and not ref:
            ref = page_url
        if not ref or ref.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
            continue
        absolute, _fragment = urldefrag(urljoin(page_url, ref))
        if not _same_origin(absolute, page_url):
            continue
        method = str(item.get("method") or "GET").upper()
        input_names = tuple(str(name) for name in item.get("input_names", ()))
        file_input_names = tuple(str(name) for name in item.get("file_input_names", ()))
        enctype = str(item.get("enctype") or "")
        key = (kind, method, absolute, input_names, enctype, file_input_names)
        if key in seen:
            continue
        seen.add(key)
        record = {"kind": kind, "url": absolute}
        if kind == "form":
            record["method"] = method
            record["input_names"] = list(input_names)
            record["enctype"] = str(item.get("enctype") or "")
            record["file_input_names"] = list(file_input_names)
        results.append(record)
        if len(results) >= limit:
            break
    if len(results) < limit:
        for item in _script_requests(body, page_url):
            key = (item["kind"], item["method"], item["url"])
            if any((row.get("kind"), row.get("method", "GET"), row.get("url")) == key
                   for row in results):
                continue
            results.append(item)
            if len(results) >= limit:
                break
    return results


def has_credential_pair_in_html_comment(body: str) -> bool:
    """Detect a username/email plus password in one HTML comment, without retaining values."""
    return extract_credential_pair_from_html_comment(body) is not None


def extract_credential_pair_from_html_comment(body: str) -> dict[str, str] | None:
    """Extract one bounded candidate pair for volatile validation use only.

    Callers must not serialize or log the returned values. Normalized findings
    continue to carry only the exposure kind and a redaction marker.
    """
    if not body:
        return None
    parser = _ReferenceParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:
        pass
    user_pattern = re.compile(
        r"\b(?:email|username|user)\s*[:=]\s*([^\s<>'\";&]{1,256})", re.I
    )
    password_pattern = re.compile(
        r"\b(?:password|pass|pwd)\s*[:=]\s*([^\s<>'\";&]{1,256})", re.I
    )
    for comment in parser.comments:
        user = user_pattern.search(comment)
        password = password_pattern.search(comment)
        if user and password:
            username_value = unescape(user.group(1)).strip()
            password_value = unescape(password.group(1)).strip()
            if username_value and password_value:
                return {"username": username_value, "password": password_value}
    return None


# These names are intentionally bounded to credential-like fields.  The
# helpers below return values only to the volatile credential vault; callers
# must keep them out of findings, prompts, and reports.
_USER_FIELD_RE = re.compile(r"^(?:email|e-mail|username|user|login|account)$", re.I)
_SECRET_FIELD_RE = re.compile(
    r"^(?:password|pass|pwd|secret|token|api[_-]?key|auth[_-]?token)$", re.I
)
_BODY_FIELD_RE = re.compile(
    r"(?i)(?:[\"']?)(email|e-mail|username|user|login|account|password|pass|pwd|secret|token|api[_-]?key|auth[_-]?token)"
    r"(?:[\"']?)\s*[:=]\s*(?:\"([^\"]{1,256})\"|'([^']{1,256})'|([^\s,;}<>&]{1,256}))"
)
_HIDDEN_INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
_ATTR_RE = re.compile(r"([\w:-]+)\s*=\s*([\"'])(.*?)\2", re.I | re.S)
_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)^(?:x-(?:debug|internal|test|dev)-(?:user|username|email|password|pass|pwd|secret|token)|"
    r"x-(?:api-key|auth-token|secret|password|username|email)|api-key|api_key)$"
)


def _scalar_credential_fields(value, fields: dict[str, str]) -> None:
    """Collect scalar credential-like JSON fields without retaining structure."""
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).strip()
            if isinstance(item, (str, int, float)) and item not in ("", None):
                if _USER_FIELD_RE.fullmatch(name) or _SECRET_FIELD_RE.fullmatch(name):
                    fields[name.casefold()] = str(item)[:256]
            elif isinstance(item, (dict, list)):
                _scalar_credential_fields(item, fields)
    elif isinstance(value, list):
        for item in value:
            _scalar_credential_fields(item, fields)


def _body_credential_fields(body: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    if not body:
        return fields

    # Parse JSON responses first so nested fields are handled without relying
    # on JavaScript/HTML punctuation.
    stripped = body.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            import json
            parsed = json.loads(body)
        except (ValueError, TypeError):
            parsed = None
        if parsed is not None:
            _scalar_credential_fields(parsed, fields)

    # Inline JavaScript and hidden form values are covered by the same bounded
    # key/value grammar.  Ignore variable references such as emailInput.value
    # so a field declaration is not mistaken for an exposed credential.
    for match in _BODY_FIELD_RE.finditer(body):
        key = match.group(1).casefold()
        value = next((part for part in match.groups()[1:] if part is not None), "").strip()
        if not value or value.casefold() in {"null", "undefined", "true", "false"}:
            continue
        # Only unquoted values can be variable references such as
        # ``emailInput.value``.  A quoted email address legitimately contains
        # a dot and must remain eligible.
        if match.group(4) is not None and ("." in value or
                                           value.casefold().endswith((".value", ".text"))):
            continue
        fields.setdefault(key, value[:256])

    # HTML attributes can contain quoted values with spaces; parse them as a
    # separate pass rather than weakening the bounded JS/JSON expression.
    for tag in _HIDDEN_INPUT_RE.findall(body):
        attrs = {key.casefold(): value for key, _quote, value in _ATTR_RE.findall(tag)}
        if str(attrs.get("type", "")).casefold() != "hidden":
            continue
        name = str(attrs.get("name", "")).strip()
        value = str(attrs.get("value", "")).strip()
        if value and (_USER_FIELD_RE.fullmatch(name) or _SECRET_FIELD_RE.fullmatch(name)):
            fields.setdefault(name.casefold(), value[:256])
    return fields


def extract_credential_candidate(body: str, headers: dict | None = None) -> dict | None:
    """Return one bounded credential/secret candidate for volatile use.

    The returned mapping contains ``kind``, redacted-field names, and optional
    username/password values.  It intentionally supports a single secret-like
    field as an exposure signal while only a real pair is eligible for the
    credential-login family.
    """
    comment_pair = extract_credential_pair_from_html_comment(body)
    if comment_pair:
        return {
            "kind": "html_comment_pair",
            "fields": ["username_or_email", "password"],
            **comment_pair,
        }

    body_fields = _body_credential_fields(body)
    header_fields: dict[str, str] = {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            name = str(key).strip()
            if _SENSITIVE_HEADER_RE.fullmatch(name) and value is not None:
                text = str(value).strip()
                if text:
                    lowered_name = name.casefold()
                    suffix = lowered_name.rsplit("-", 1)[-1]
                    if suffix in {"user", "username", "email"}:
                        canonical = "username"
                    elif suffix in {"password", "pass", "pwd"}:
                        canonical = "password"
                    elif suffix in {"token", "secret", "api_key", "api-key"} or \
                            lowered_name in {"x-api-key", "api-key", "api_key"}:
                        canonical = "token"
                    else:
                        canonical = lowered_name
                    header_fields[canonical] = text[:256]

    fields = {**body_fields, **header_fields}
    username = next((value for key, value in fields.items() if _USER_FIELD_RE.fullmatch(key)), None)
    password = next((value for key, value in fields.items() if _SECRET_FIELD_RE.fullmatch(key)), None)
    if not fields:
        return None
    if username and password:
        if header_fields and not body_fields:
            kind = "response_header_pair"
        elif _HIDDEN_INPUT_RE.search(body or ""):
            kind = "hidden_form_pair"
        elif body.lstrip().startswith(("{", "[")):
            kind = "json_credential_pair"
        else:
            kind = "inline_credential_pair"
        return {"kind": kind, "fields": ["username_or_email", "password"],
                "username": username, "password": password}

    secret_key = next((key for key in fields if _SECRET_FIELD_RE.fullmatch(key)), None)
    return {"kind": "response_header_secret" if header_fields and not body_fields
            else "credential_field", "fields": [secret_key or "credential_like_field"],
            "pair_available": False}
