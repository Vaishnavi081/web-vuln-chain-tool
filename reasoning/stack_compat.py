"""Filter clearly stack-specific hypotheses using recorded technology metadata."""

from urllib.parse import urlsplit


def _technology_markers(findings):
    markers = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        context = finding.get("response_context")
        if not isinstance(context, dict):
            continue
        technology = context.get("technology")
        if isinstance(technology, str):
            markers.append(technology.casefold())
        for product in context.get("products", []):
            if isinstance(product, dict):
                markers.extend(str(product.get(key) or "").casefold()
                               for key in ("product", "vendor"))
    return " ".join(markers)


def _juice_shop_route_signature(findings):
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        try:
            path = urlsplit(str(finding.get("value") or "")).path.casefold()
        except ValueError:
            continue
        if (path == "/api/users" or path.startswith("/rest/user/")
                or path == "/api/challenges"):
            return True
    return False


def filter_stack_incompatible_chains(findings, chains):
    findings = [finding for finding in findings if isinstance(finding, dict)
                and not finding.get("spa_fallback")
                and finding.get("type") != "spa_fallback_group"]
    stack_text = _technology_markers(findings)
    has_node_stack = any(name in stack_text for name in ("express", "node"))
    has_php_stack = "php" in stack_text
    has_non_php_stack = any(name in stack_text for name in (
        "express", "node", "werkzeug", "flask", "python", "django", "rails",
        "ruby", "tomcat", "spring", "java", "asp.net", "dotnet", "golang",
        "gin", "actix", "rust",
    )) or _juice_shop_route_signature(findings)
    excluded = []

    # This family sends a JavaScript/NoSQL operator-shaped value, so require
    # positive Express/Node metadata rather than guessing the backend.
    if not has_node_stack and "nosql_injection_login" in chains:
        excluded.append("nosql_injection_login")

    if has_non_php_stack and not has_php_stack:
        excluded.extend(chain for chain in chains
                        if "php" in str(chain).casefold() and chain not in excluded)

    return [chain for chain in chains if chain not in excluded], excluded
