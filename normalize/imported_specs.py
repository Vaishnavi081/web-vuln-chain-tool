"""Passive route hints from OpenAPI and HAR artifacts.

Importing an artifact never sends requests. HAR entries are accepted only when
their origin exactly matches the selected target. Request values, cookies,
authorization headers, response bodies, and query values are discarded.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml


_METHODS = {"get", "head", "post", "put", "patch", "delete", "options"}
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_RECORDS = 3000
_SENSITIVE_SEGMENT = re.compile(r"token|secret|password|credential|session|api.?key", re.I)


def _origin(url: str) -> tuple[str, str, int | None] | None:
    try:
        parsed = urlsplit(str(url))
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        return parsed.scheme.lower(), parsed.hostname.casefold(), parsed.port
    except ValueError:
        return None


def _target_origin(target_url: str) -> tuple[str, str, int | None]:
    origin = _origin(target_url)
    if origin is None:
        raise ValueError("target URL must have an HTTP or HTTPS origin")
    return origin


def _origin_url(target_url: str) -> str:
    parsed = urlsplit(target_url)
    hostname = parsed.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    port = f":{parsed.port}" if parsed.port is not None else ""
    return f"{parsed.scheme.lower()}://{hostname}{port}"


def _safe_path(path: str) -> str | None:
    """Keep a route path without query/fragment or likely secret path pieces."""
    try:
        path = urlsplit(str(path)).path
    except ValueError:
        return None
    if not path.startswith("/") or path.startswith("//") or len(path) > 512:
        return None
    parts = path.split("/")
    safe = []
    for part in parts:
        decoded = unquote(part)
        if (decoded in {".", ".."} or "/" in decoded or "\\" in decoded
                or any(ord(ch) < 32 for ch in decoded)):
            return None
        if len(decoded) >= 32 or "@" in decoded or _SENSITIVE_SEGMENT.search(decoded):
            safe.append("[redacted]")
        else:
            safe.append(part)
    return "/".join(safe)


def _finding(path: str, method: str, source: str, *, base_origin: str, status=None,
             input_names=None, media_type=None) -> dict | None:
    route = _safe_path(path)
    method = str(method or "GET").upper()
    if route is None or method.lower() not in _METHODS:
        return None
    context = {}
    if type(status) is int and 100 <= status <= 599:
        context["status"] = status
    if isinstance(media_type, str) and re.fullmatch(r"[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+", media_type):
        context["media_type"] = media_type.lower()
    names = sorted({str(name)[:80] for name in (input_names or [])
                    if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name)})
    return {
        "type": "endpoint",
        "value": base_origin + route,
        "source": source,
        "response_context": context,
        "severity": "info",
        "detail": {"method": method, "artifact_route_hint": True,
                   "input_names": names[:80]},
    }


def _read_json_or_yaml(path: str | Path):
    candidate = Path(path)
    size = candidate.stat().st_size
    if size > _MAX_FILE_BYTES:
        raise ValueError(f"artifact exceeds {_MAX_FILE_BYTES} bytes")
    content = candidate.read_text(encoding="utf-8")
    if candidate.suffix.casefold() in {".yaml", ".yml"}:
        return yaml.safe_load(content)
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        return yaml.safe_load(content)


def import_openapi(path: str | Path, target_url: str) -> tuple[list[dict], dict]:
    """Read OpenAPI routes as passive hints, ignoring server URLs and values."""
    _target_origin(target_url)
    base_origin = _origin_url(target_url)
    document = _read_json_or_yaml(path)
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        raise ValueError("OpenAPI document must contain a paths object")
    findings = []
    total = 0
    for route, path_item in document["paths"].items():
        if not isinstance(route, str) or not isinstance(path_item, dict):
            continue
        shared_parameters = path_item.get("parameters", [])
        shared_names = [item.get("name") for item in shared_parameters if isinstance(item, dict)] if isinstance(shared_parameters, list) else []
        for method, operation in path_item.items():
            if str(method).casefold() not in _METHODS or not isinstance(operation, dict):
                continue
            total += 1
            if total > _MAX_RECORDS:
                raise ValueError(f"OpenAPI document exceeds {_MAX_RECORDS} operations")
            names = list(shared_names)
            params = operation.get("parameters", [])
            if isinstance(params, list):
                names.extend(item.get("name") for item in params if isinstance(item, dict))
            request_body = operation.get("requestBody")
            if isinstance(request_body, dict):
                content = request_body.get("content")
                if isinstance(content, dict):
                    for media in content.values():
                        schema = media.get("schema") if isinstance(media, dict) else None
                        properties = schema.get("properties") if isinstance(schema, dict) else None
                        if isinstance(properties, dict):
                            names.extend(properties.keys())
            record = _finding(route, method, "openapi", base_origin=base_origin,
                              input_names=names)
            if record:
                findings.append(record)
    return findings, {"operations_seen": total, "routes_imported": len(findings)}


def import_har(path: str | Path, target_url: str) -> tuple[list[dict], dict]:
    """Import only exact-origin HAR entries as route hints, stripping values."""
    target_origin = _target_origin(target_url)
    base_origin = _origin_url(target_url)
    document = _read_json_or_yaml(path)
    entries = document.get("log", {}).get("entries", []) if isinstance(document, dict) else []
    if not isinstance(entries, list):
        raise ValueError("HAR document must contain log.entries")
    findings = []
    skipped_origin = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        url = request.get("url")
        if not isinstance(url, str) or _origin(url) != target_origin:
            skipped_origin += 1
            continue
        try:
            parsed = urlsplit(url)
        except ValueError:
            skipped_origin += 1
            continue
        names = []
        for param in request.get("queryString", []) if isinstance(request.get("queryString"), list) else []:
            if isinstance(param, dict):
                names.append(param.get("name"))
        post_data = request.get("postData") if isinstance(request.get("postData"), dict) else {}
        for param in post_data.get("params", []) if isinstance(post_data.get("params"), list) else []:
            if isinstance(param, dict):
                names.append(param.get("name"))
        content_type = post_data.get("mimeType")
        response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        record = _finding(parsed.path or "/", request.get("method", "GET"), "har",
                          base_origin=base_origin,
                          status=response.get("status"), input_names=names,
                          media_type=content_type)
        if record:
            findings.append(record)
        if len(findings) > _MAX_RECORDS:
            raise ValueError(f"HAR exceeds {_MAX_RECORDS} same-origin entries")
    return findings, {"same_origin_entries_imported": len(findings),
                      "entries_skipped_for_origin": skipped_origin}
