"""Profile registry for application adapters."""

import json
from pathlib import Path
import re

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

    allowed = set(GENERIC_PROFILE) | {
        "login_path", "login_method", "login_content_type", "register_path",
        "register_method", "register_content_type", "protected_path",
        "protected_method", "registration_assertion", "admin_confirmation",
        "idor_workflow",
    }
    unexpected = set(data) - allowed
    if unexpected:
        raise ValueError("application profile has unsupported fields: "
                         + ", ".join(sorted(str(item) for item in unexpected)))
    profile = dict(GENERIC_PROFILE)
    profile.update(data)
    if not isinstance(profile.get("adapter"), str) or not profile["adapter"].strip():
        raise ValueError("application profile adapter must be a non-empty string")
    workflow = profile.get("idor_workflow")
    if workflow is not None:
        required = {"register_path", "login_path", "create_path", "object_path",
                    "email_field", "password_field", "auth_header", "auth_prefix",
                    "token_path", "principal_id_path", "principal_role_path",
                    "object_id_path", "owner_id_path", "marker_path", "marker_field"}
        if not isinstance(workflow, dict) or set(workflow) != required:
            raise ValueError("idor_workflow must define the complete supported field set")
        route_fields = ("register_path", "login_path", "create_path", "object_path")
        if any(not isinstance(workflow[field], str) or not workflow[field].startswith("/")
               or workflow[field].startswith("//") or "?" in workflow[field]
               or "#" in workflow[field]
               or any(part in {".", ".."} for part in workflow[field].split("/"))
               for field in route_fields):
            raise ValueError("idor_workflow routes must be relative HTTP paths without query or fragment")
        if not re.search(r"\{[A-Za-z_][A-Za-z0-9_]*\}", workflow["object_path"]):
            raise ValueError("idor_workflow object_path must contain a named object ID parameter")
        for field in required - set(route_fields):
            if not isinstance(workflow[field], str) or (field != "auth_prefix" and not workflow[field]):
                raise ValueError(f"idor_workflow {field} must be a non-empty string")
        dotted_fields = ("token_path", "principal_id_path", "principal_role_path",
                         "object_id_path", "owner_id_path", "marker_path")
        if any(not re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", workflow[field])
               for field in dotted_fields):
            raise ValueError("idor_workflow response paths must be dotted JSON paths")
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", workflow["email_field"])
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", workflow["password_field"])
                or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", workflow["auth_header"])
                or len(workflow["auth_prefix"]) > 64
                or any(ord(ch) < 32 for ch in workflow["auth_prefix"])):
            raise ValueError("idor_workflow request field or authentication settings are invalid")
    return profile
