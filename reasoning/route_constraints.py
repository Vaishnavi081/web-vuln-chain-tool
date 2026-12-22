"""Route binding shared by initial plans, fallbacks, and bounded repairs."""
from __future__ import annotations

import re
from urllib.parse import urlsplit


_PLACEHOLDER = re.compile(r"\{\{\s*[A-Za-z0-9_]+\s*\}\}")


def route_path(value) -> str:
    """Return a local HTTP route path, excluding query strings and fragments."""
    if not isinstance(value, str) or not value.strip():
        return ""
    value = value.strip()
    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    if parsed.scheme:
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.netloc:
            return ""
        return parsed.path or "/"
    if value.startswith("/") and not parsed.netloc:
        return parsed.path or "/"
    return ""


def observed_route_paths(findings) -> set[str]:
    """Collect paths present in recon findings, excluding SPA and live-only records."""
    routes = set()
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        if (finding.get("spa_fallback") or finding.get("type") == "spa_fallback_group"
                or finding.get("type") in {"live_response", "response"}
                or finding.get("source") == "adaptive_validator"):
            continue
        path = route_path(finding.get("value"))
        if path:
            routes.add(path)
    return routes


def route_is_observed(value, routes) -> bool:
    """Match a literal route or a single-segment template to a recon route."""
    path = route_path(value)
    if not path:
        return False
    normalized_routes = {route_path(route) for route in routes or []}
    normalized_routes.discard("")
    if path in normalized_routes:
        return True
    placeholders = list(_PLACEHOLDER.finditer(path))
    if not placeholders:
        return False
    parts = []
    offset = 0
    for match in placeholders:
        parts.append(re.escape(path[offset:match.start()]))
        parts.append("[^/]+")
        offset = match.end()
    parts.append(re.escape(path[offset:]))
    pattern = re.compile("^" + "".join(parts) + "$")
    return any(pattern.fullmatch(route) is not None for route in normalized_routes)


def unobserved_step_paths(steps, findings) -> list[str]:
    """List any HTTP step routes that are absent from recon output."""
    routes = observed_route_paths(findings)
    invalid = []

    def visit(items):
        if not isinstance(items, list):
            invalid.append("[missing steps]")
            return
        for step in items:
            if not isinstance(step, dict):
                invalid.append("[invalid step]")
                continue
            action = str(step.get("action") or "").casefold()
            if action == "forge_jwt":
                continue
            if action == "any_of":
                visit(step.get("alternatives"))
                continue
            path = step.get("path")
            if not route_is_observed(path, routes):
                invalid.append(route_path(path) or "[missing path]")

    visit(steps)
    return list(dict.fromkeys(invalid))
