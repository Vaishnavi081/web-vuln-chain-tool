"""Profile registry for application adapters."""

import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import yaml

from adapters.generic import PROFILE as GENERIC_PROFILE
from adapters.juice_shop import PROFILE as JUICE_SHOP_PROFILE
from adapters.test_fixture import PROFILE as TEST_FIXTURE_PROFILE

APP_PROFILES = {"generic": GENERIC_PROFILE, "juice-shop": JUICE_SHOP_PROFILE,
                "test-fixture": TEST_FIXTURE_PROFILE}


def get_profile(name: str | None) -> dict:
    """Return a built-in profile or load an explicit local JSON/YAML profile."""
    requested = str(name or "generic")
    known = APP_PROFILES.get(requested.lower())
    if known is not None:
        return dict(known)

    path = Path(requested).expanduser()
    if not path.is_file():
        raise ValueError(f"unknown profile name or unreadable profile file: {requested}")
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("application profile file exceeds 1 MiB")
    raw = path.read_text(encoding="utf-8")
    if path.suffix.casefold() == ".json":
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("application profile must be a JSON/YAML object")

    allowed = set(GENERIC_PROFILE) | set(JUICE_SHOP_PROFILE) | set(TEST_FIXTURE_PROFILE) | {
        "login_path", "login_method", "login_content_type", "register_path",
        "register_method", "register_content_type", "protected_path",
        "protected_method", "registration_assertion", "admin_confirmation",
        "idor_workflow", "auto_detect_paths", "registration_identity_field",
        "registration_password_field", "login_identity_field", "login_password_field",
        "privilege_values",
        "auth_header", "auth_prefix", "registration_field_values", "login_field_values",
    }
    unexpected = set(data) - allowed
    if unexpected:
        raise ValueError("application profile has unsupported fields: "
                         + ", ".join(sorted(str(item) for item in unexpected)))
    profile = dict(GENERIC_PROFILE)
    profile.update(data)
    if not isinstance(profile.get("adapter"), str) or not profile["adapter"].strip():
        raise ValueError("application profile adapter must be a non-empty string")
    for field in ("registration_identity_field", "registration_password_field",
                  "login_identity_field", "login_password_field"):
        value = profile.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value):
            raise ValueError(f"application profile {field} must be a safe field name")
    privilege_values = profile.get("privilege_values", {})
    if (not isinstance(privilege_values, dict)
            or any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", key)
                   or not isinstance(value, (str, int, bool)) for key, value in privilege_values.items())):
        raise ValueError("privilege_values must map safe field names to scalar values")
    for field in ("registration_field_values", "login_field_values"):
        values = profile.get(field, {})
        if (not isinstance(values, dict)
                or any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", key)
                       or not isinstance(value, (str, int, bool)) for key, value in values.items())):
            raise ValueError(f"{field} must map safe field names to scalar values")
    if (not isinstance(profile.get("auth_header"), str)
            or not re.fullmatch(r"[A-Za-z0-]{1,64}", profile["auth_header"])
            or not isinstance(profile.get("auth_prefix"), str)
            or len(profile["auth_prefix"]) > 64
            or any(ord(char) < 32 for char in profile["auth_prefix"])):
        raise ValueError("application profile authentication header settings are invalid")
    for field in ("registration_fields", "login_fields", "privilege_fields", "token_paths"):
        values = profile.get(field, ())
        if (not isinstance(values, (list, tuple))
                or any(not isinstance(value, str)
                       or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value)
                       for value in values)):
            raise ValueError(f"application profile {field} must contain safe field paths")
    repeat_field = profile.get("registration_repeat_field")
    if repeat_field is not None and (not isinstance(repeat_field, str)
                                     or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", repeat_field)):
        raise ValueError("registration_repeat_field must be a safe field name or null")
    workflow = profile.get("idor_workflow")
    if workflow is not None:
        if isinstance(workflow, dict) and "email_field" in workflow and "identity_field" not in workflow:
            workflow = dict(workflow)
            workflow["identity_field"] = workflow.pop("email_field")
            profile["idor_workflow"] = workflow
        required = {"register_path", "login_path", "create_path", "object_path",
                    "create_mode",
                    "identity_field", "password_field", "identity_template",
                    "auth_header", "auth_prefix",
                    "token_path", "registration_id_path", "principal_id_source",
                    "principal_id_path", "principal_role_path",
                    "object_id_path", "owner_id_path", "marker_path", "marker_field"}
        if not isinstance(workflow, dict) or set(workflow) != required:
            raise ValueError("idor_workflow must define the complete supported field set")
        if workflow["create_mode"] not in ("request", "owner_login"):
            raise ValueError("idor_workflow create_mode must be request or owner_login")
        route_fields = ("register_path", "login_path", "object_path")
        if any(not isinstance(workflow[field], str) or not workflow[field].startswith("/")
               or workflow[field].startswith("//") or "?" in workflow[field]
               or "#" in workflow[field]
               or any(part in {".", ".."} for part in workflow[field].split("/"))
               for field in route_fields):
            raise ValueError("idor_workflow routes must be relative HTTP paths without query or fragment")
        create_path = workflow["create_path"]
        if workflow["create_mode"] == "request":
            if (not isinstance(create_path, str) or not create_path.startswith("/")
                    or create_path.startswith("//") or "?" in create_path or "#" in create_path
                    or any(part in {".", ".."} for part in create_path.split("/"))):
                raise ValueError("request-based idor_workflow needs a safe create_path")
        elif create_path is not None:
            raise ValueError("owner_login idor_workflow must set create_path to null")
        if not re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}", workflow["object_path"]):
            raise ValueError("idor_workflow object_path must contain a named object ID parameter")
        for field in required - set(route_fields):
            if field in {"create_mode", "create_path", "marker_path", "marker_field",
                         "principal_role_path", "identity_template"}:
                continue
            if not isinstance(workflow[field], str) or (field != "auth_prefix" and not workflow[field]):
                raise ValueError(f"idor_workflow {field} must be a non-empty string")
        identity_template = workflow["identity_template"]
        if (not isinstance(identity_template, str) or len(identity_template) > 160
                or identity_template.count("{principal}") != 1
                or identity_template.count("{run}") != 1
                or not re.fullmatch(
                    r"(?:[A-Za-z0-9_.@+-]|\{(?:principal|run)\})+", identity_template,
                )):
            raise ValueError(
                "idor_workflow.identity_template must safely define one {principal} and one {run}"
            )
        if workflow["principal_id_source"] not in ("registration", "login"):
            raise ValueError("principal_id_source must be registration or login")
        dotted_fields = ("token_path", "registration_id_path", "principal_id_path",
                         "object_id_path", "owner_id_path")
        if any(not isinstance(workflow[field], str)
               or not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", workflow[field])
               for field in dotted_fields):
            raise ValueError("idor_workflow response paths must be dotted JSON paths")
        role_path = workflow["principal_role_path"]
        if role_path is not None and (not isinstance(role_path, str)
                                      or not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", role_path)):
            raise ValueError("principal_role_path must be a dotted JSON path or null")
        marker_path, marker_field = workflow["marker_path"], workflow["marker_field"]
        if workflow["create_mode"] == "request":
            if (not isinstance(marker_path, str)
                    or not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", marker_path)
                    or not isinstance(marker_field, str) or not marker_field):
                raise ValueError("request-based idor_workflow needs marker_path and marker_field")
        elif marker_path is not None or marker_field is not None:
            raise ValueError("owner_login idor_workflow must set marker fields to null")
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", workflow["identity_field"])
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", workflow["password_field"])
                or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", workflow["auth_header"])
                or len(workflow["auth_prefix"]) > 64
                or any(ord(ch) < 32 for ch in workflow["auth_prefix"])):
            raise ValueError("idor_workflow request field or authentication settings are invalid")
    jwt = profile.get("jwt_workflow")
    if jwt is not None:
        required_jwt = {
            "token_path", "auth_header", "auth_prefix", "strategy",
            "claim_overrides", "baseline_denial_statuses", "success_statuses",
            "confirmation",
        }
        if not isinstance(jwt, dict) or set(jwt) != required_jwt:
            raise ValueError("jwt_workflow must define the complete supported field set")
        for field in ("login_path", "protected_path"):
            route = profile.get(field)
            if (not isinstance(route, str) or not route.startswith("/")
                    or route.startswith("//") or "?" in route or "#" in route
                    or any(part in {".", ".."} for part in route.split("/"))):
                raise ValueError(f"jwt_workflow requires a safe profile.{field}")
        if str(profile.get("login_method") or "").upper() != "POST":
            raise ValueError("jwt_workflow requires an observed POST login operation")
        if str(profile.get("protected_method") or "").upper() not in {"GET", "HEAD"}:
            raise ValueError("jwt_workflow protected_method must be GET or HEAD")
        if not isinstance(profile.get("login_content_type"), str):
            raise ValueError("jwt_workflow requires profile.login_content_type")
        login_values = profile.get("login_field_values")
        login_fields = set(profile.get("login_fields", ()))
        if (not isinstance(login_values, dict) or not login_values
                or not set(login_values).issubset(login_fields)):
            raise ValueError("jwt_workflow requires explicit login_field_values in login_fields")
        if (not isinstance(jwt["token_path"], str)
                or not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", jwt["token_path"])):
            raise ValueError("jwt_workflow.token_path must be a dotted JSON path")
        if (not isinstance(jwt["auth_header"], str)
                or not re.fullmatch(r"[A-Za-z0-]{1,64}", jwt["auth_header"])
                or not isinstance(jwt["auth_prefix"], str)
                or len(jwt["auth_prefix"]) > 64
                or any(ord(char) < 32 for char in jwt["auth_prefix"])):
            raise ValueError("jwt_workflow authentication settings are invalid")
        if jwt["strategy"] != "none":
            raise ValueError("jwt_workflow currently supports only the bounded unsigned-token strategy")
        claims = jwt["claim_overrides"]
        if (not isinstance(claims, dict) or not claims
                or any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", key)
                       for key in claims)):
            raise ValueError("jwt_workflow.claim_overrides must be a nonempty JSON object")

        def json_value_is_safe(value, depth=0):
            if depth > 8:
                return False
            if value is None or type(value) in (str, int, float, bool):
                return True
            if isinstance(value, list):
                return len(value) <= 80 and all(json_value_is_safe(item, depth + 1)
                                                for item in value)
            if isinstance(value, dict):
                return len(value) <= 80 and all(
                    isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", key)
                    and json_value_is_safe(item, depth + 1)
                    for key, item in value.items()
                )
            return False

        if not json_value_is_safe(claims):
            raise ValueError("jwt_workflow.claim_overrides contains unsupported JSON values")
        for field in ("baseline_denial_statuses", "success_statuses"):
            values = jwt[field]
            if (not isinstance(values, list) or not values
                    or any(type(value) is not int or not 100 <= value <= 599
                           for value in values)):
                raise ValueError(f"jwt_workflow.{field} must be a nonempty HTTP status list")
        if not set(jwt["baseline_denial_statuses"]).issubset({401, 403, 404}):
            raise ValueError("jwt_workflow baseline statuses must express denied access")
        if any(not 200 <= status < 300 for status in jwt["success_statuses"]):
            raise ValueError("jwt_workflow success statuses must be successful HTTP statuses")
        confirmation = jwt["confirmation"]
        if (not isinstance(confirmation, dict) or set(confirmation) != {"json_equals"}
                or not isinstance(confirmation["json_equals"], dict)
                or not confirmation["json_equals"] or not json_value_is_safe(confirmation)):
            raise ValueError("jwt_workflow.confirmation must contain an exact json_equals effect")
    auto_paths = profile.get("auto_detect_paths")
    if auto_paths is not None and (not isinstance(auto_paths, (list, tuple))
                                   or not auto_paths or any(
                                       not isinstance(path, str) or not path.startswith("/")
                                       or path.startswith("//") for path in auto_paths)):
        raise ValueError("auto_detect_paths must be a non-empty list of relative paths")
    return profile


def detect_profile(findings: list[dict]) -> str | None:
    """Select a profile only when its full route signature is present."""
    observed = set()
    for finding in findings or []:
        if not isinstance(finding, dict) or finding.get("type") not in {
                "endpoint", "hidden_endpoint", "discovered_endpoint", "declared_endpoint"}:
            continue
        value = finding.get("value")
        try:
            path = (urlsplit(str(value)).path or "/").rstrip("/").casefold() or "/"
        except ValueError:
            continue
        observed.add(path)
    for name, profile in APP_PROFILES.items():
        signatures = profile.get("auto_detect_paths") or ()
        normalized = {(str(path).rstrip("/").casefold() or "/") for path in signatures}
        if normalized and normalized.issubset(observed):
            return name
    return None
