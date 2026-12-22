"""Project confirmed request/response observations into redacted evidence records.

The projection keeps step linkage and exact safe security-relevant assertions,
while replacing credentials, tokens, personal identifiers, and arbitrary values.
It never sends requests or calls a model.
"""

from __future__ import annotations

from hashlib import sha256
import json
import re
from urllib.parse import urlsplit

_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
_SAFE_ENUMS = {"admin", "customer", "user", "guest", "anonymous", "public", "private",
               "success", "failed", "ok", "error", "unauthorized", "forbidden"}
_SAFE_BOOL_FIELDS = {"isactive", "enabled", "success", "isadmin"}
_SAFE_ROLE_FIELDS = {"role", "principal_role", "user_role"}
_IDENTITY_FIELDS = {
    "author", "email", "username", "userid", "user_id", "owner", "ownerid",
    "owner_id", "principalid", "principal_id",
}
_ACTOR_OUTPUT_FIELDS = {
    "author", "email", "username", "userid", "user_id", "owner", "ownerid",
    "owner_id", "principalid", "principal_id",
}
_CORRELATION_FIELDS = {"message", "comment", "text"}


def _path(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    path = parsed.path if parsed.scheme or parsed.netloc else value.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/") or any(ord(char) < 32 for char in path):
        return None
    return path


def _safe_value(key, value):
    """Keep only low-risk enum/boolean facts that support security assertions."""
    key_name = str(key).rsplit(".", 1)[-1].casefold()
    if key_name in _SAFE_ROLE_FIELDS and isinstance(value, str) and value.casefold() in _SAFE_ENUMS:
        return value.casefold()
    if key_name in _SAFE_BOOL_FIELDS and type(value) is bool:
        return value
    return "<redacted>"


def _identity_ref(value):
    """Return a stable pseudonym for an identity value without disclosing it."""
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    normalized = str(value).strip().casefold()
    if not normalized or normalized == "<redacted>":
        return None
    return "identity:" + sha256(normalized.encode()).hexdigest()[:12]


def _actor_identity(chain, steps):
    principal = chain.get("principal_context") if isinstance(chain.get("principal_context"), dict) else {}
    for key in ("principal_identity", "principal_id", "email", "username"):
        ref = _identity_ref(principal.get(key))
        if ref:
            return ref
    for step in steps:
        body = step.get("body") if isinstance(step, dict) else None
        if isinstance(body, dict):
            for key in ("email", "username", "userId", "user_id"):
                ref = _identity_ref(body.get(key))
                if ref:
                    return ref
    return None


def _identity_fields(value, prefix=""):
    result = {}
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if str(key).casefold() in _IDENTITY_FIELDS:
                ref = _identity_ref(item)
                if ref:
                    result[path] = ref
            if isinstance(item, (dict, list)):
                result.update(_identity_fields(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            result.update(_identity_fields(item, f"{prefix}.{index}" if prefix else str(index)))
    return result


def _directly_contains_marker(value, markers):
    return (isinstance(value, dict) and any(
        str(key).casefold() in _CORRELATION_FIELDS and isinstance(item, str)
        and item in markers
        for key, item in value.items()
    ))


def _response_identity_fields(event, markers):
    raw = event.get("body_json") if isinstance(event, dict) else None
    if raw is None:
        raw = event.get("body_preview") if isinstance(event, dict) else None
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            preview = event.get("body_preview") if isinstance(event, dict) else None
            if not isinstance(preview, str) or preview == raw:
                return {}
            try:
                raw = json.loads(preview)
            except (json.JSONDecodeError, TypeError):
                return {}
    if not isinstance(raw, (dict, list)):
        return {}
    # When a response contains a collection, only use the object correlated to
    # a submitted message/comment/text marker. This avoids comparing the actor
    # to unrelated users elsewhere in the response.
    if markers:
        nodes = []
        def collect(value):
            if isinstance(value, dict):
                if _directly_contains_marker(value, markers):
                    nodes.append(value)
                else:
                    for item in value.values():
                        collect(item)
            elif isinstance(value, list):
                for item in value:
                    collect(item)
        collect(raw)
        if nodes:
            fields = {}
            for node in nodes:
                fields.update(_identity_fields(node))
            return fields
        return {}
    return _identity_fields(raw)


def response_json_paths(event, *, limit=128, max_depth=8):
    """Return bounded JSON key paths from a response without retaining values."""
    supplied = event.get("response_json_paths") if isinstance(event, dict) else None
    if isinstance(supplied, list):
        return sorted({
            path for path in supplied
            if isinstance(path, str)
            and len(path) <= 256
            and re.fullmatch(r"[A-Za-z0-9_.]{1,256}", path)
        })[:limit]
    raw = event.get("body_json") if isinstance(event, dict) else None
    if raw is None and isinstance(event, dict):
        raw = event.get("body_preview")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return []
    if not isinstance(raw, (dict, list)):
        return []

    paths = set()

    def visit(value, prefix="", depth=0):
        if depth >= max_depth or len(paths) >= limit:
            return
        if isinstance(value, dict):
            for key, child in value.items():
                if (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,64}", key)):
                    continue
                path = f"{prefix}.{key}" if prefix else key
                if len(path) <= 256:
                    paths.add(path)
                    visit(child, path, depth + 1)
                if len(paths) >= limit:
                    break
        elif isinstance(value, list):
            for index, child in enumerate(value):
                path = f"{prefix}.{index}" if prefix else str(index)
                if len(path) <= 256:
                    paths.add(path)
                    visit(child, path, depth + 1)
                if len(paths) >= limit:
                    break

    visit(raw)
    return sorted(paths)


def _correlation_markers(steps):
    markers = set()
    for step in steps:
        body = step.get("body") if isinstance(step, dict) else None
        if not isinstance(body, dict):
            continue
        for key, value in body.items():
            if str(key).casefold() in _CORRELATION_FIELDS and isinstance(value, str) and value:
                markers.add(value)
    return markers


def _safe_assertion_values(step):
    expect = step.get("expect") if isinstance(step.get("expect"), dict) else {}
    result = {}
    for key in ("status", "status_in", "json_has", "body_differs_from_unauthenticated"):
        if key in expect:
            value = expect[key]
            if key == "json_has" and isinstance(value, str):
                result[key] = value
            elif key == "json_has" and isinstance(value, list):
                result[key] = [item for item in value if isinstance(item, str)]
            elif key == "body_differs_from_unauthenticated" and value is True:
                result[key] = True
            elif key in {"status", "status_in"}:
                result[key] = value
    for key in ("json_equals", "json_not_equals"):
        mapping = expect.get(key)
        if isinstance(mapping, dict):
            safe_mapping = {path: _safe_value(path, value) for path, value in mapping.items()
                            if isinstance(path, str)}
            if safe_mapping:
                result[key] = safe_mapping
    array_spec = expect.get("json_array_contains")
    if (isinstance(array_spec, dict) and isinstance(array_spec.get("path"), str)
            and isinstance(array_spec.get("match"), dict)):
        safe_match = {key: _safe_value(key, value)
                      for key, value in array_spec["match"].items() if isinstance(key, str)}
        if safe_match:
            result["json_array_contains"] = {"path": array_spec["path"], "match": safe_match}
    return result


def _event_summary(event, markers=()):
    if not isinstance(event, dict):
        return None
    method = event.get("method")
    path = _path(event.get("url") or event.get("path"))
    if not isinstance(method, str) or method.upper() not in _METHODS or not path:
        return None
    result = {"method": method.upper(), "path": path}
    status = event.get("status_code")
    if type(status) is int and 100 <= status <= 599:
        result["status"] = status
    if type(event.get("ok")) is bool:
        result["request_completed"] = event["ok"]
    identity_fields = _response_identity_fields(event, markers)
    if identity_fields:
        result["identity_fields_in_response"] = identity_fields
    supplied_paths = event.get("response_json_paths") if isinstance(event, dict) else None
    if isinstance(supplied_paths, list):
        json_paths = sorted({path for path in supplied_paths
                             if isinstance(path, str) and len(path) <= 256})
    else:
        json_paths = response_json_paths(event)
    if json_paths:
        result["response_json_paths"] = json_paths
    if type(event.get("baseline")) is bool:
        result["baseline"] = event["baseline"]
    for source_key, output_key in (("assertions", "assertions"),
                                   ("confirmation_assertions", "confirmation_assertions")):
        values = event.get(source_key)
        if not isinstance(values, list):
            continue
        summary = []
        for item in values:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            row = {"name": item["name"]}
            if type(item.get("passed")) is bool:
                row["passed"] = item["passed"]
            strength = item.get("strength")
            if strength in {"weak", "medium", "strong"}:
                row["strength"] = strength
            summary.append(row)
        if summary:
            result[output_key] = summary
    return result


def _request_path_matches(template_path, observed_path):
    if template_path == observed_path:
        return True
    template_parts = template_path.split("/")
    observed_parts = observed_path.split("/")
    if len(template_parts) != len(observed_parts):
        return False
    return all(
        bool(re.fullmatch(r"\{\{[A-Za-z_][A-Za-z0-9_]*\}\}", template_part))
        or template_part == observed_part
        for template_part, observed_part in zip(template_parts, observed_parts)
    )


def _request_projection(step):
    method = step.get("method")
    path = _path(step.get("path"))
    if not isinstance(method, str) or method.upper() not in _METHODS or not path:
        raise ValueError("confirmed chain contains an invalid request method or path")
    body = step.get("body")
    safe_body = {}
    if isinstance(body, dict):
        for key, value in sorted(body.items()):
            if isinstance(key, str):
                safe_body[key] = _safe_value(key, value)
    headers = step.get("headers")
    header_names = sorted(key for key in headers if isinstance(key, str)) if isinstance(headers, dict) else []
    folded_names = {name.casefold() for name in header_names}
    return {
        "method": method.upper(),
        "path": path,
        "body_fields": sorted(safe_body),
        "safe_body_values": safe_body,
        "identity_fields": _identity_fields(body),
        "header_names": header_names,
        "authorization_header_present": "authorization" in folded_names,
        "cookie_header_present": "cookie" in folded_names,
    }


def build_linked_chain_observation(report: dict, *, chain_index: int = 0,
                                   dataset_id: str = "linked-chain-observation",
                                   source_report_sha256: str | None = None):
    """Return hash-bound evidence and safe records for one confirmed chain.

    Request steps are paired to their recorded response events by method and
    target-relative path, preserving repeated baseline/authenticated responses
    on a step. Body/header values are never returned.
    """
    if not isinstance(report, dict) or not isinstance(report.get("chains_confirmed"), list):
        raise ValueError("report needs a chains_confirmed list")
    chains = report["chains_confirmed"]
    if type(chain_index) is not int or not 0 <= chain_index < len(chains):
        raise ValueError("chain_index is out of range")
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        raise ValueError("dataset_id must be nonempty text")
    chain = chains[chain_index]
    if not isinstance(chain, dict) or chain.get("status") != "confirmed":
        raise ValueError("selected chain must be confirmed")
    steps = chain.get("steps")
    events = chain.get("evidence")
    if not isinstance(steps, list) or not steps or not isinstance(events, list) or not events:
        raise ValueError("confirmed chain needs request steps and response observations")

    markers = _correlation_markers(steps)
    event_rows = [_event_summary(item, markers) for item in events]
    if any(item is None for item in event_rows):
        raise ValueError("confirmed chain contains a response without method/path linkage")
    unmatched = set(range(len(event_rows)))
    role = (chain.get("principal_context", {}).get("principal_role")
            if isinstance(chain.get("principal_context"), dict) else None)
    safe_role = role.casefold() if isinstance(role, str) and role.casefold() in _SAFE_ENUMS else None
    records = []
    actor_identity = _actor_identity(chain, steps)
    for step_number, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise ValueError("confirmed chain contains a malformed request step")
        request = _request_projection(step)
        matching_indexes = [event_index for event_index in sorted(unmatched)
                            if event_rows[event_index]
                            and event_rows[event_index]["method"] == request["method"]
                            and _request_path_matches(request["path"],
                                                      event_rows[event_index]["path"])]
        if not matching_indexes:
            raise ValueError(f"step {step_number} has no method/path-matched response observation")
        chosen_indexes = [matching_indexes[0]]
        if event_rows[matching_indexes[0]].get("baseline") is True:
            previous_index = matching_indexes[0]
            for event_index in matching_indexes[1:]:
                if event_index != previous_index + 1:
                    break
                chosen_indexes.append(event_index)
                previous_index = event_index
                if event_rows[event_index].get("baseline") is not True:
                    break
        matches = [event_rows[event_index] for event_index in chosen_indexes]
        observed_paths = {item["path"] for item in matches if isinstance(item, dict)}
        if len(observed_paths) == 1:
            request["path"] = next(iter(observed_paths))
        for index in chosen_indexes:
            unmatched.discard(index)
        observation = {
            "step_number": step_number,
            "request": request,
            "actor_identity": actor_identity or "<redacted>",
            "identity_fields_in_request": request["identity_fields"],
            "principal_context": {
                "request_principal_role": safe_role if request["authorization_header_present"] else None,
                "post_chain_principal_role": safe_role,
                "principal_identity": actor_identity or "<redacted>",
            },
            "expected_assertions": _safe_assertion_values(step),
            "observed_responses": matches,
        }
        response_identity_fields = {}
        for response in matches:
            response_fields = response.get("identity_fields_in_response", {})
            if isinstance(response_fields, dict):
                response_identity_fields.update(response_fields)
            if actor_identity and isinstance(response_fields, dict):
                output_refs = [ref for path, ref in response_fields.items()
                               if path.rsplit(".", 1)[-1].casefold() in _ACTOR_OUTPUT_FIELDS]
                if output_refs:
                    response["actor_output_mismatch"] = any(
                        ref != actor_identity for ref in output_refs
                    )
        if response_identity_fields:
            observation["identity_fields_in_response"] = response_identity_fields
        if actor_identity and any(
                path.rsplit(".", 1)[-1].casefold() in _ACTOR_OUTPUT_FIELDS
                for path in response_identity_fields):
            observation["actor_output_mismatch"] = any(
                ref != actor_identity for path, ref in response_identity_fields.items()
                if path.rsplit(".", 1)[-1].casefold() in _ACTOR_OUTPUT_FIELDS
            )
        span_id = f"E{step_number:02d}_linked_request_principal_response"
        span = json.dumps(observation, ensure_ascii=True, sort_keys=True,
                          separators=(",", ":"), allow_nan=False)
        chain_identity = f"{dataset_id}|{chain_index}|{step_number}|{request['method']}|{request['path']}"
        record_id = "OBS-" + sha256(chain_identity.encode()).hexdigest()[:12]
        records.append({
            "record_id": record_id,
            "primary_class": "observed_http_behavior",
            "type": "linked_chain_step",
            "value": request["path"],
            "evidence_spans": {span_id: span},
        })

    if unmatched:
        raise ValueError("chain response observations could not all be linked to request steps")
    if (source_report_sha256 is not None
            and (not isinstance(source_report_sha256, str)
                 or re.fullmatch(r"[0-9a-f]{64}", source_report_sha256) is None)):
        raise ValueError("source_report_sha256 must be a lowercase SHA-256 digest")
    evidence = {
        "schema_version": 1,
        "dataset_id": dataset_id.strip(),
        "kind": "recorded",
        "evidence_projection": "linked_request_principal_response_v3",
        "evidence_note": (
            "Method/path-linked request and response assertions; request credentials, token values, "
            "personal identifiers, and arbitrary response values are redacted. Safe JSON key paths "
            "are retained without response values. Actor and output identities are pseudonymized, "
            "with correlated actor/output mismatch stated explicitly."
        ),
        "records": [{"record_id": row["record_id"], "evidence": row["evidence_spans"]}
                    for row in records],
    }
    if source_report_sha256:
        evidence["source_report_sha256"] = source_report_sha256
    return evidence, records
