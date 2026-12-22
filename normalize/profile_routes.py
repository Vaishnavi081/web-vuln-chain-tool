"""Operator-declared application routes, kept distinct from scanner evidence."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit


_ROUTE_DECLARATIONS = (
    ("login_path", "authn", "login_method", "login_content_type", "login_fields"),
    ("register_path", "authn", "register_method", "register_content_type", "registration_fields"),
    ("protected_path", "authz", "protected_method", "protected_content_type", None),
)


def _route_key(value: str) -> str:
    try:
        return (urlsplit(str(value or "")).path or "/").rstrip("/").casefold() or "/"
    except ValueError:
        return ""


def declared_profile_routes(findings: list[dict], profile: dict, target_url: str) -> list[dict]:
    """Create bounded route findings for profile paths missing from recon.

    These records preserve their `profile` source and explicitly say that
    reachability was not observed. They can bind a route-gated plan because
    the selected operator profile declared the route, not because the scanner
    found it.
    """
    if not isinstance(profile, dict) or not target_url:
        return []
    target = urlsplit(target_url)
    endpoint_types = {
        "endpoint", "hidden_endpoint", "discovered_endpoint", "declared_endpoint",
    }
    existing = {
        (_route_key(item.get("value")), str((item.get("detail") or {}).get("method") or "").upper())
        for item in (findings or [])
        if isinstance(item, dict)
        and item.get("type") in endpoint_types
        and item.get("value")
        and isinstance(item.get("detail"), dict)
    }
    declarations: dict[tuple[str, str], dict] = {}
    for path_key, primary_class, method_key, content_type_key, fields_key in _ROUTE_DECLARATIONS:
        raw_path = profile.get(path_key)
        if not isinstance(raw_path, str) or not raw_path:
            continue
        parsed = urlsplit(raw_path)
        if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or parsed.path.startswith("//"):
            continue
        method = str(profile.get(method_key) or "").upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            continue
        url = urljoin(target_url.rstrip("/") + "/", raw_path)
        resolved = urlsplit(url)
        if (resolved.scheme.casefold(), resolved.netloc.casefold()) != (
                target.scheme.casefold(), target.netloc.casefold()):
            continue
        key = _route_key(url)
        if not key or (key, method) in existing:
            continue
        entry = declarations.setdefault((key, method), {
            "value": url,
            "primary_classes": [],
            "methods": [],
            "body_fields": [],
            "content_types": [],
            "declared_roles": [],
        })
        entry["primary_classes"].append(primary_class)
        entry["methods"].append(method)
        entry["declared_roles"].append(path_key.removesuffix("_path"))
        if fields_key:
            entry["body_fields"].extend(
                str(field) for field in profile.get(fields_key, ())
                if isinstance(field, str)
            )
        content_type = profile.get(content_type_key)
        if isinstance(content_type, str) and content_type:
            entry["content_types"].append(content_type)

    # Declarative two-principal workflows may name routes that are not part of
    # the ordinary login/register/protected trio. Preserve them as operator
    # declarations so route binding stays independent of application names.
    workflow = profile.get("idor_workflow")
    if isinstance(workflow, dict):
        workflow_routes = []
        if isinstance(workflow.get("create_path"), str):
            workflow_routes.append((workflow["create_path"], "POST", "idor_create"))
        if isinstance(workflow.get("object_path"), str):
            workflow_routes.append((workflow["object_path"], "GET", "idor_object"))
        for raw_path, method, role in workflow_routes:
            parsed = urlsplit(raw_path)
            if parsed.scheme or parsed.netloc or not parsed.path.startswith("/"):
                continue
            url = urljoin(target_url.rstrip("/") + "/", raw_path)
            resolved = urlsplit(url)
            if (resolved.scheme.casefold(), resolved.netloc.casefold()) != (
                    target.scheme.casefold(), target.netloc.casefold()):
                continue
            key = _route_key(url)
            if not key or (key, method) in existing:
                continue
            entry = declarations.setdefault((key, method), {
                "value": url, "primary_classes": [], "methods": [],
                "body_fields": [], "content_types": [], "declared_roles": [],
            })
            entry["primary_classes"].append("authz")
            entry["methods"].append(method)
            entry["declared_roles"].append(role)
            if role == "idor_create" and isinstance(workflow.get("marker_field"), str):
                entry["body_fields"].append(workflow["marker_field"])

    output = []
    for entry in declarations.values():
        body_fields = list(dict.fromkeys(entry["body_fields"]))
        content_types = list(dict.fromkeys(entry["content_types"]))
        detail = {
            "method": entry["methods"][0],
            "reference_kind": "profile_declaration",
            "declared_roles": list(dict.fromkeys(entry["declared_roles"])),
        }
        if body_fields:
            detail["body_fields"] = body_fields
        if content_types:
            detail["content_type"] = content_types[0]
            detail["body_shape"] = "json" if "json" in content_types[0].casefold() else "form"
        classes = set(entry["primary_classes"])
        output.append({
            "type": "declared_endpoint",
            "value": entry["value"],
            "source": "profile",
            "severity": "info",
            "detail": detail,
            "primary_class": "authz" if "authz" in classes else "authn",
            "what_this_establishes": (
                "The selected operator profile declares this route and request convention."
            ),
            "what_this_does_not_establish": (
                "The route was not independently reached or verified by reconnaissance."
            ),
        })
    return output
