"""Generic controls for chains that claim privilege escalation or IDOR."""
from __future__ import annotations

from copy import deepcopy
import re


PRIVILEGE_RANKS = {
    0: {"anonymous", "guest", "visitor"},
    1: {"user", "regular", "member", "customer", "viewer", "basic", "standard"},
    2: {"moderator", "editor", "staff", "operator"},
    3: {"admin", "administrator", "owner", "root", "superuser", "superadmin"},
}

IDOR_FAMILIES = {
    "sqli_auth_bypass_to_idor",
    "idor_to_account_takeover",
    "graphql_introspection_to_bola",
    "multi_session_idor_read",
}


def _denial_statuses(step: dict) -> set[int] | None:
    expected = step.get("expect")
    if not isinstance(expected, dict):
        return None
    statuses = expected.get("status_in")
    if statuses is None and isinstance(expected.get("status"), int):
        statuses = [expected["status"]]
    if not isinstance(statuses, (list, tuple, set)) or not statuses:
        return None
    try:
        values = set(statuses)
    except TypeError:
        return None
    return values if values and all(
        isinstance(item, int) and not isinstance(item, bool) for item in values
    ) else None


def privilege_rank(role) -> int | None:
    """Rank only common, explicit role labels; unknown labels stay unknown."""
    if not isinstance(role, (str, int)) or isinstance(role, bool):
        return None
    normalized = re.sub(r"[^a-z0-9]+", "", str(role).casefold())
    if normalized.startswith("role"):
        normalized = normalized[4:]
    for rank, labels in PRIVILEGE_RANKS.items():
        if normalized in {re.sub(r"[^a-z0-9]+", "", label) for label in labels}:
            return rank
    return None


def principal_summary(context: dict | None) -> dict:
    """Keep only identity facts that were explicitly extracted from responses."""
    context = context if isinstance(context, dict) else {}
    result = {}
    for key in ("principal_role", "principal_id"):
        value = context.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            result[key] = value
    names = context.get("available_session_variables")
    if isinstance(names, (list, tuple, set)):
        result["available_session_variables"] = sorted(
            str(name) for name in names
            if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_]+", name)
        )
    return result


def ensure_chain_controls(chain_type: str, steps: list[dict]) -> list[dict]:
    """Add the visible same-resource control required before JWT forgery."""
    result = deepcopy(steps if isinstance(steps, list) else [])
    if chain_type != "jwt_forgery_to_admin":
        if chain_type in IDOR_FAMILIES and result:
            has_extracted_role = any(
                isinstance(step.get("extract"), dict)
                and "principal_role" in step["extract"]
                for step in result if isinstance(step, dict)
            )
            if chain_type != "multi_session_idor_read" or has_extracted_role:
                for step in reversed(result):
                    if step.get("method") and step.get("action") is None:
                        step["requires_principal_role"] = "regular"
                        break
        return result

    forge_index = next((i for i, step in enumerate(result)
                        if step.get("action") == "forge_jwt"), None)
    if forge_index is None:
        return result
    protected = next((step for step in result[forge_index + 1:]
                      if step.get("method") and step.get("action") is None), None)
    if protected is None:
        return result
    protected["principal_control_target"] = True
    if any(step.get("principal_control") == "privilege_denied"
           for step in result[:forge_index]):
        return result

    denied_codes = {401, 403, 302, 303}
    for candidate in result[:forge_index]:
        statuses = _denial_statuses(candidate)
        if (candidate.get("method") and candidate.get("path") == protected.get("path")
                and statuses is not None and statuses <= denied_codes):
            candidate["principal_control"] = "privilege_denied"
            return result

    forge = result[forge_index]
    source = str(forge.get("source") or "")
    source_match = re.fullmatch(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}", source)
    source_name = source_match.group(1) if source_match else None
    bind = str(forge.get("bind") or "forged_token")
    control = deepcopy(protected)

    def replace_forged(value):
        if isinstance(value, str):
            if source_name:
                return value.replace("{{" + bind + "}}", "{{" + source_name + "}}")
            return value.replace("{{" + bind + "}}", "")
        if isinstance(value, dict):
            return {key: replace_forged(item) for key, item in value.items()}
        if isinstance(value, list):
            return [replace_forged(item) for item in value]
        return value

    control = replace_forged(control)
    if not source_name:
        headers = control.get("headers") or {}
        control["headers"] = {
            key: value for key, value in headers.items()
            if bind.casefold() not in str(value).casefold()
        }
    control.pop("confirm", None)
    control["expect"] = {"status_in": [401, 403, 302, 303]}
    control["principal_control"] = "privilege_denied"
    control["note"] = (
        "Control: use the ordinary session on this same protected resource; it must be denied "
        "before the forged-token request can test privilege escalation"
    )
    result.insert(forge_index, control)
    return result


def chain_control_issue(chain_type: str, steps: list[dict],
                        principal_context: dict | None = None) -> str | None:
    """Return a fail-closed plan gap for claims that need a baseline control."""
    if chain_type == "jwt_forgery_to_admin":
        forge_index = next((i for i, step in enumerate(steps)
                            if step.get("action") == "forge_jwt"), None)
        if forge_index is None:
            return "JWT privilege claim has no forge step"
        controls = [step for step in steps[:forge_index]
                    if step.get("principal_control") == "privilege_denied"]
        if not controls:
            return "JWT privilege claim requires a same-resource denied-access control before forgery"
        protected = next((step for step in steps[forge_index + 1:]
                          if step.get("method")), None)
        if protected and not any(
                control.get("path") == protected.get("path")
                and (statuses := _denial_statuses(control)) is not None
                and statuses <= {401, 403, 302, 303}
                for control in controls):
            return "JWT baseline control must test the same protected resource and require denial"
        if not any(step.get("confirm") for step in steps[forge_index + 1:]
                   if step.get("method")):
            return "JWT privilege claim requires an explicit final-effect assertion after the control"

    if chain_type in IDOR_FAMILIES:
        if not steps or any(not isinstance(step, dict) for step in steps):
            return "IDOR claim requires a complete list of request steps"
        prior_extracts = {}
        for step in steps[:-1]:
            if isinstance(step.get("extract"), dict):
                prior_extracts.update(step["extract"])
        known_principal = principal_summary(principal_context)
        if (chain_type != "multi_session_idor_read"
                and "principal_role" not in prior_extracts
                and "principal_role" not in known_principal):
            return "IDOR claim requires principal_role from the authenticated session"
        if ("principal_id" not in prior_extracts
                and "principal_id" not in known_principal):
            return "IDOR claim requires principal_role and principal_id extracted from the authenticated response"
        final_confirm = steps[-1].get("confirm") if steps else None
        comparisons = final_confirm.get("json_not_equals") if isinstance(final_confirm, dict) else None
        if not isinstance(comparisons, dict) or not any(
                value == "{{principal_id}}" for value in comparisons.values()):
            return "IDOR claim requires a final owner-field comparison against the authenticated principal_id"
        if chain_type == "multi_session_idor_read":
            owner_login = next((step for step in steps[:-1]
                                if isinstance(step, dict)
                                and str(step.get("method", "")).upper() == "POST"
                                and isinstance(step.get("body"), dict)
                                and step["body"].get("email") == "{{owner_email}}"
                                and isinstance(step.get("extract"), dict)
                                and "owner_token" in step["extract"]), None)
            actor_login = next((step for step in steps[:-1]
                                if isinstance(step, dict)
                                and str(step.get("method", "")).upper() == "POST"
                                and isinstance(step.get("body"), dict)
                                and step["body"].get("email") == "{{actor_email}}"
                                and isinstance(step.get("extract"), dict)
                                and step["extract"].get("actor_token")), None)
            if not owner_login or not actor_login or steps.index(owner_login) >= steps.index(actor_login):
                return "Multi-session IDOR needs separate owner and actor logins with extracted sessions"
            registration_steps = [step for step in steps
                                  if str(step.get("step_id", "")).endswith("REGISTER")]
            if len(registration_steps) != 2 or any(
                    not isinstance(step.get("body"), dict)
                    or not any(value in {"{{owner_email}}", "{{actor_email}}"}
                               for value in step["body"].values())
                    or set(str(key).casefold() for key in step["body"]) & {
                        "role", "admin", "isadmin", "permissions", "privileges",
                    }
                    for step in registration_steps):
                return "Multi-session IDOR must create two distinct regular accounts without privileged fields"
            if "owner_token" not in owner_login["extract"]:
                return "Owner session must be extracted before creating the test object"
            object_ids = {
                name for step in steps[:steps.index(actor_login)]
                for name in (step.get("extract", {}) if isinstance(step, dict)
                             and isinstance(step.get("extract"), dict) else {})
                if name == "object_id"
            }
            final = steps[-1]
            actor_token_bound = isinstance(final.get("headers"), dict) and any(
                "{{actor_token}}" in str(value) for value in final["headers"].values()
            )
            owner_read = any(
                isinstance(step, dict) and step.get("method") == "GET"
                and step.get("path") == final.get("path")
                and isinstance(step.get("headers"), dict)
                and any("{{owner_token}}" in str(value)
                        for value in step["headers"].values())
                and isinstance(step.get("expect"), dict)
                and step["expect"].get("status") == 200
                for step in steps[:steps.index(actor_login)]
            )
            if not object_ids or not actor_token_bound or not owner_read:
                return "Multi-session IDOR needs an owner-bound object, owner-access baseline, and actor request to the same object"
    return None
