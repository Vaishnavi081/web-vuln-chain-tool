"""Record sanitized same-origin browser transactions as a HAR-compatible file."""

from __future__ import annotations

from datetime import datetime, timezone
import argparse
import hashlib
import hmac
from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit
import uuid


_VERSION = "1.0"
_MAX_ENTRIES = 3000
_MAX_BODY_BYTES = 1_000_000
_SENSITIVE = re.compile(
    r"(?:auth|cookie|password|passwd|secret|csrf|email|phone|credential|api[_-]?key|session|token)",
    re.IGNORECASE,
)
_TOKEN_KEYS = {"token", "access_token", "session_token"}
_SAFE_HEADERS = {"accept", "content-type", "origin", "referer", "user-agent", "x-requested-with"}
_REFERENCE_VALUE = re.compile(r"[A-Za-z0-9_-]{6,128}\Z")
_DYNAMIC_PATH_SEGMENT = re.compile(
    r"(?:^[0-9]{4,}$|(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]{8,}$|"
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}$|^.{32,}$)"
)


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _origin(value: str) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target must be a valid HTTP(S) URL") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
        raise ValueError("Target must be an HTTP(S) URL without embedded credentials")
    effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
    if effective_port == 0:
        raise ValueError("Target must use a valid HTTP(S) port")
    return parsed.scheme.lower(), parsed.hostname.lower(), effective_port


def _origin_text(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    default = 443 if scheme == "https" else 80
    formatted_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{formatted_host}" + (f":{port}" if port != default else "")


def _reference_eligible(value: object) -> bool:
    """Match the frozen analyzer's value-shape gate before pseudonymizing."""
    if type(value) is int:
        return abs(value) >= 10000
    if not isinstance(value, str) or not _REFERENCE_VALUE.fullmatch(value):
        return False
    if value.isdigit():
        return len(value) >= 5
    return any(char.isalpha() for char in value) and any(char.isdigit() for char in value)


class BrowserTransactionRecorder:
    """Collect actual browser requests for one explicitly labelled session.

    Sensitive values are removed or replaced with per-capture keyed opaque
    references before a HAR entry is retained. The ephemeral key is never
    written to the artifact or manifest.
    """

    def __init__(self, target_url: str, principal_ref: str, session_ref: str | None = None):
        if not isinstance(principal_ref, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", principal_ref):
            raise ValueError("principal-ref must be a short opaque label using letters, digits, dot, underscore or dash")
        self.origin = _origin(target_url)
        self.origin_text = _origin_text(self.origin)
        self.principal_ref = principal_ref
        self.session_ref = session_ref or f"session-{uuid.uuid4().hex[:16]}"
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", self.session_ref):
            raise ValueError("session-ref must be a short opaque label using letters, digits, dot, underscore or dash")
        self.capture_id = str(uuid.uuid4())
        self.capture_started_at = _now_text()
        self.capture_started_monotonic = time.monotonic()
        self._salt = secrets.token_bytes(32)
        self.entries: list[dict] = []
        self.route_hints: list[dict] = []
        self._entries_by_request: dict[object, dict] = {}
        self._hint_keys: set[tuple[str, str, str]] = set()
        self._attached_pages: set[int] = set()

    def _opaque(self, value: object) -> str:
        if isinstance(value, str):
            tagged = value
        elif value is None:
            tagged = "null:"
        elif type(value) is int:
            # HAR query values are strings. Canonical decimal text preserves
            # exact correlation when a JSON integer is consumed in a query.
            tagged = str(value)
        else:
            tagged = type(value).__name__ + ":" + json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        digest = hmac.new(self._salt, tagged.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()
        return "v" + digest[:24]

    def _safe_value(self, key: str | None, value: object) -> object:
        if key and key.casefold() in _TOKEN_KEYS:
            return self._opaque(value)
        if key and _SENSITIVE.search(key):
            return "[redacted]"
        if isinstance(value, (dict, list)):
            return self._sanitize_json(value)
        if value is None:
            return None
        return self._opaque(value) if _reference_eligible(value) else "[opaque]"

    def _sanitize_json(self, value: object, depth: int = 0) -> object:
        if depth > 20:
            return "[omitted]"
        if isinstance(value, dict):
            result = {}
            for key, child in list(value.items())[:500]:
                if not isinstance(key, str) or len(key) > 120:
                    continue
                result[key] = self._safe_value(key, child) if not isinstance(child, (dict, list)) else self._sanitize_json(child, depth + 1)
            return result
        if isinstance(value, list):
            return [
                self._sanitize_json(child, depth + 1)
                if isinstance(child, (dict, list)) else self._safe_value(None, child)
                for child in value[:500]
            ]
        return self._safe_value(None, value)

    def _safe_url(self, value: str) -> str:
        try:
            parsed = urlsplit(value)
            safe_origin = _origin_text(_origin(value))
        except ValueError:
            return self.origin_text + "/"
        path_parts = parsed.path.split("/")
        safe_parts = [
            (self._opaque(unquote(part)) if _reference_eligible(unquote(part)) else "[opaque]")
            if _DYNAMIC_PATH_SEGMENT.fullmatch(unquote(part)) else part
            for part in path_parts
        ]
        safe_path = "/".join(safe_parts) or "/"
        pairs = []
        try:
            for name, raw in parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=500):
                pairs.append((
                    name,
                    "[redacted]" if _SENSITIVE.search(name) else
                    self._opaque(raw) if _reference_eligible(raw) else "[opaque]",
                ))
        except ValueError:
            pairs = [("[redacted]", "[redacted]")]
        safe_query = urlencode(pairs, doseq=True)
        return urlunsplit((parsed.scheme.lower(), urlsplit(safe_origin).netloc, safe_path, safe_query, ""))

    def _safe_headers(self, headers: dict[str, str]) -> list[dict[str, str]]:
        safe = []
        for name, value in headers.items():
            lower = name.lower()
            if lower in _SAFE_HEADERS:
                if lower == "content-type":
                    value = value.split(";", 1)[0].strip()[:128]
                elif lower in {"origin", "referer"}:
                    value = self._safe_url(value)
                elif lower == "user-agent":
                    value = "[browser-user-agent]"
                safe.append({"name": name, "value": value[:512]})
            elif lower == "authorization":
                parts = value.strip().split(None, 1)
                if len(parts) == 2:
                    safe.append({"name": name, "value": parts[0] + " " + self._opaque(parts[1])})
            elif lower in {"cookie", "set-cookie"}:
                safe.append({"name": name, "value": "[redacted]"})
        return safe

    def _safe_post_data(self, request) -> dict | None:
        raw = request.post_data
        if not isinstance(raw, str):
            return None
        mime = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if len(raw.encode("utf-8", errors="replace")) > _MAX_BODY_BYTES:
            return {"mimeType": mime or "application/octet-stream", "comment": "body omitted above size limit"}
        if "json" in mime or raw.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(raw)
                sanitized = self._sanitize_json(parsed)
            except (json.JSONDecodeError, RecursionError, TypeError):
                return {"mimeType": mime or "application/json", "comment": "malformed JSON body omitted"}
            return {"mimeType": mime or "application/json", "text": json.dumps(sanitized, separators=(",", ":"))}
        if mime == "application/x-www-form-urlencoded":
            try:
                pairs = parse_qsl(raw, keep_blank_values=True, max_num_fields=500)
            except ValueError:
                return {"mimeType": mime, "comment": "form body omitted above field limit"}
            safe_pairs = [
                (key, "[redacted]" if _SENSITIVE.search(key) else
                 self._opaque(value) if _reference_eligible(value) else "[opaque]")
                for key, value in pairs
            ]
            return {"mimeType": mime, "text": urlencode(safe_pairs, doseq=True)}
        return {"mimeType": mime or "application/octet-stream", "comment": "non-JSON body omitted"}

    def _request_entry(self, request) -> dict | None:
        try:
            if _origin(request.url) != self.origin:
                return None
        except ValueError:
            return None
        if len(self.entries) >= _MAX_ENTRIES:
            return None
        request_url = self._safe_url(request.url)
        headers = self._safe_headers(request.headers)
        post_data = self._safe_post_data(request)
        har_request = {
            "method": request.method,
            "url": request_url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": headers,
            "queryString": [
                {"name": name, "value": value}
                for name, value in parse_qsl(urlsplit(request_url).query, keep_blank_values=True)
            ],
            "headersSize": -1,
            "bodySize": -1,
        }
        if post_data is not None:
            har_request["postData"] = post_data
        entry = {
            "startedDateTime": _now_text(),
            "time": -1,
            "request": har_request,
            "response": {
                "status": 0,
                "statusText": "No response observed",
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": [],
                "content": {"size": -1, "mimeType": "application/octet-stream"},
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": -1,
            },
            "cache": {},
            "timings": {"blocked": -1, "dns": -1, "connect": -1, "send": 0, "wait": -1, "receive": -1, "ssl": -1},
            "_web_chain": {
                "entry_id": f"browser-{len(self.entries) + 1:04d}",
                "sequence": len(self.entries) + 1,
                "source": "playwright_browser_request_event",
                "request_dispatched": True,
                "response_observed": False,
                "request_complete_observed": False,
                "principal_ref": self.principal_ref,
                "session_ref": self.session_ref,
                "resource_type": request.resource_type,
            },
        }
        entry["_capture_started_monotonic"] = time.monotonic()
        self.entries.append(entry)
        self._entries_by_request[request] = entry
        return entry

    def _record_response(self, response) -> None:
        entry = self._entries_by_request.get(response.request)
        if entry is None:
            return
        try:
            response_headers = response.headers
            content_type = response_headers.get("content-type", "application/octet-stream").split(";", 1)[0].strip().lower()
            content = {"size": -1, "mimeType": content_type or "application/octet-stream"}
            if "json" in content_type:
                content_length = response_headers.get("content-length")
                if not content_length or (content_length.isdigit() and int(content_length) <= _MAX_BODY_BYTES):
                    try:
                        raw_body = response.body()
                        if len(raw_body) <= _MAX_BODY_BYTES:
                            body = json.loads(raw_body.decode("utf-8"))
                            content["text"] = json.dumps(self._sanitize_json(body), separators=(",", ":"))
                            content["size"] = len(content["text"].encode("utf-8"))
                    except Exception:
                        pass
            entry["response"] = {
                "status": response.status,
                "statusText": HTTPStatus(response.status).phrase if response.status in HTTPStatus._value2member_map_ else "",
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": self._safe_headers(response_headers),
                "content": content,
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": content["size"],
            }
            entry["_web_chain"]["response_observed"] = True
            entry["_web_chain"]["response_status"] = response.status
        except Exception:
            # Browser observation should retain the dispatched request even if
            # a response object is incomplete or its body is unavailable.
            pass

    def _complete_request(self, request) -> None:
        entry = self._entries_by_request.get(request)
        if entry is None:
            return
        started = entry.pop("_capture_started_monotonic", None)
        if started is not None:
            elapsed_ms = max(0, round((time.monotonic() - started) * 1000, 2))
            entry["time"] = elapsed_ms
            entry["timings"]["wait"] = elapsed_ms
        entry["_web_chain"]["request_complete_observed"] = True

    def _record_failure(self, request) -> None:
        entry = self._entries_by_request.get(request)
        if entry is None:
            return
        started = entry.pop("_capture_started_monotonic", None)
        if started is not None:
            elapsed_ms = max(0, round((time.monotonic() - started) * 1000, 2))
            entry["time"] = elapsed_ms
            entry["timings"]["wait"] = elapsed_ms
        entry["_web_chain"]["request_complete_observed"] = True
        entry["_web_chain"]["failure_observed"] = True

    def _collect_hints(self, page) -> None:
        try:
            hints = page.evaluate("""() => {
              const out = [];
              for (const el of document.querySelectorAll('a[href]')) {
                out.push({url: el.href, method: 'GET', source: 'anchor'});
              }
              for (const el of document.querySelectorAll('form')) {
                out.push({url: el.action || location.href,
                          method: (el.method || 'GET').toUpperCase(), source: 'form'});
              }
              return out.slice(0, 500);
            }""")
        except Exception:
            return
        for hint in hints if isinstance(hints, list) else []:
            if not isinstance(hint, dict) or not isinstance(hint.get("url"), str):
                continue
            try:
                if _origin(hint["url"]) != self.origin:
                    continue
            except ValueError:
                continue
            method = str(hint.get("method", "GET")).upper()
            safe_url = self._safe_url(hint["url"])
            parsed = urlsplit(safe_url)
            key = method, parsed.path, str(hint.get("source", "page"))
            if key in self._hint_keys:
                continue
            self._hint_keys.add(key)
            self.route_hints.append({
                "hint_id": f"hint-{len(self.route_hints) + 1:04d}",
                "method": method,
                "route": parsed.path,
                "source": hint.get("source", "page"),
                "request_dispatched": False,
                "response_observed": False,
            })

    def attach(self, page) -> None:
        """Attach to one Playwright page before its first navigation."""
        identity = id(page)
        if identity in self._attached_pages:
            raise ValueError("Recorder is already attached to this page")
        self._attached_pages.add(identity)
        page.on("request", self._request_entry)
        page.on("response", self._record_response)
        page.on("requestfinished", self._complete_request)
        page.on("requestfailed", self._record_failure)
        page.on("domcontentloaded", lambda: self._collect_hints(page))

    def document(self) -> dict:
        entries = []
        for original in self.entries:
            entry = {key: value for key, value in original.items() if not key.startswith("_")}
            entry["_web_chain"] = dict(original["_web_chain"])
            entries.append(entry)
        finished = _now_text()
        log = {
            "version": "1.2",
            "creator": {"name": "web-chain-tool browser recorder", "version": _VERSION},
            "pages": [],
            "entries": entries,
            "_web_chain_capture": {
                "schema_version": 1,
                "capture_id": self.capture_id,
                "source": "operator_browser_session",
                "target_origin": self.origin_text,
                "principal_ref": self.principal_ref,
                "session_ref": self.session_ref,
                "started_at": self.capture_started_at,
                "finished_at": finished,
                "request_scope": "actual_same_origin_browser_dispatched_requests",
                "route_hints": self.route_hints,
                "raw_credentials_persisted": False,
                "raw_query_values_persisted": False,
                "body_value_transform": "per_capture_HMAC_reference_or_redaction",
                "browser_dispatched_request_count": len(entries),
                "observed_response_count": sum(bool(entry["_web_chain"].get("response_observed")) for entry in entries),
                "completed_request_count": sum(bool(entry["_web_chain"].get("request_complete_observed")) for entry in entries),
            },
        }
        return {"log": log}

    def write(self, output: Path) -> dict:
        output = output.expanduser().resolve()
        manifest_path = output.with_name(output.name + ".manifest.json")
        if output.exists() or manifest_path.exists():
            raise FileExistsError("Choose new paths for both the HAR and its manifest")
        payload = (json.dumps(self.document(), indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        responses = sum(bool(entry["_web_chain"].get("response_observed")) for entry in self.entries)
        completed = sum(bool(entry["_web_chain"].get("request_complete_observed")) for entry in self.entries)
        manifest = {
            "schema_version": 1,
            "source": "web_chain_tool_browser_recorder",
            "recorder_version": _VERSION,
            "capture_id": self.capture_id,
            "artifact_name": output.name,
            "artifact_sha256": digest,
            "artifact_bytes": len(payload),
            "target_origin": self.origin_text,
            "principal_ref": self.principal_ref,
            "session_ref": self.session_ref,
            "started_at": self.capture_started_at,
            "finished_at": _now_text(),
            "browser_dispatched_request_count": len(self.entries),
            "observed_response_count": responses,
            "completed_request_count": completed,
            "unanswered_request_count": len(self.entries) - responses,
            "incomplete_request_count": len(self.entries) - completed,
            "route_hint_count": len(self.route_hints),
            "raw_credentials_persisted": False,
            "raw_query_values_persisted": False,
        }
        _write_new_private(output, payload)
        try:
            _write_new_private(manifest_path, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"))
        except Exception:
            output.unlink(missing_ok=True)
            raise
        return manifest


def _write_new_private(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)


def _capture(target_url: str, principal_ref: str, seconds: int, headless: bool, browser_channel: str | None) -> BrowserTransactionRecorder:
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError as exc:
        raise RuntimeError("Install the browser capture extra with python -m pip install -e '.[evidence]'") from exc
    recorder = BrowserTransactionRecorder(target_url, principal_ref)
    with sync_playwright() as playwright:
        options = {"headless": headless}
        if browser_channel:
            options["channel"] = browser_channel
        browser = playwright.chromium.launch(**options)
        try:
            context = browser.new_context()
            context.on("page", recorder.attach)
            page = context.new_page()
            if id(page) not in recorder._attached_pages:
                recorder.attach(page)
            page.goto(target_url, wait_until="domcontentloaded", timeout=30_000)
            print("Browser workflow capture started. Close the browser tab or wait for the timer to finish.", flush=True)
            deadline = time.monotonic() + seconds
            while context.pages and browser.is_connected() and time.monotonic() < deadline:
                if context.pages:
                    context.pages[0].wait_for_timeout(250)
                else:
                    time.sleep(0.25)
        finally:
            browser.close()
    return recorder


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="exploit-chain record", description=__doc__)
    parser.add_argument("url", help="Initial page URL in an authorized application")
    parser.add_argument("--principal-ref", required=True, help="Opaque operator label for this one-principal capture")
    parser.add_argument("--session-ref", help="Optional opaque session label, generated when omitted")
    parser.add_argument("--seconds", type=int, default=180, help="Capture duration from 1 to 1800 seconds")
    parser.add_argument("--headless", action="store_true", help="Run without a visible browser window")
    parser.add_argument("--browser-channel", choices=("chrome", "msedge"), help="Use an installed browser channel")
    parser.add_argument("-o", "--output", type=Path, required=True, help="New HAR output path, with a matching manifest created beside it")
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= 1800:
        parser.error("Capture duration must be between 1 and 1800 seconds")
    try:
        output = args.output.expanduser().resolve()
        if output.exists() or output.with_name(output.name + ".manifest.json").exists():
            raise FileExistsError("Choose new paths for both the HAR and its manifest")
        recorder = _capture(args.url, args.principal_ref, args.seconds, args.headless, args.browser_channel)
        manifest = recorder.write(output)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    except Exception as exc:
        parser.error(f"Browser capture failed ({type(exc).__name__})")
    print(
        f"Captured {manifest['browser_dispatched_request_count']} dispatched requests and "
        f"{manifest['observed_response_count']} responses. HAR SHA-256 {manifest['artifact_sha256']}. "
        f"Manifest: {args.output}.manifest.json",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
