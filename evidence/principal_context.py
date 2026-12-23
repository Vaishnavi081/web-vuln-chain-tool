"""Conservatively reconstruct authenticated principal contexts from HAR."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets


_MAX_AUTH_RESPONSE_BYTES = 256 * 1024
_MAX_AUTH_DEPTH = 12
_AUTH_CONTAINER_KEYS = {"session", "authentication"}
_TOKEN_KEYS = {"token", "access_token", "session_token"}
_IDENTITY_PARENT_KEYS = {"subject", "principal", "user", "account"}
_IDENTITY_LEAF_KEYS = {"key", "id"}
_AUTHORIZATION_SCHEMES = {"bearer", "session", "token"}


@dataclass(frozen=True)
class PrincipalContextEvidence:
    principal_ref: str
    session_ref: str
    authentication_response_finding_ids: tuple[str, ...]
    authentication_response_statuses: tuple[tuple[str, int], ...]
    subject_locations: tuple[str, ...]
    session_token_locations: tuple[str, ...]
    authenticated_request_finding_ids: tuple[str, ...]


@dataclass(frozen=True)
class PrincipalContextResult:
    observation_contexts: tuple[tuple[str, str, str], ...]
    evidence: tuple[PrincipalContextEvidence, ...]
    diagnostics: dict


def _json_body(entry: object) -> object | None:
    if not isinstance(entry, dict):
        return None
    response = entry.get("response")
    content = response.get("content") if isinstance(response, dict) else None
    if not isinstance(content, dict) or content.get("encoding") == "base64":
        return None
    text = content.get("text")
    if not isinstance(text, str):
        return None
    if len(text.encode("utf-8", errors="ignore")) > _MAX_AUTH_RESPONSE_BYTES:
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None


def _auth_containers(value: object, path: tuple[str, ...] = (), depth: int = 0):
    if depth > _MAX_AUTH_DEPTH or not isinstance(value, dict):
        return
    for key, child in value.items():
        if not isinstance(key, str) or len(key) > 100:
            continue
        child_path = path + (key,)
        if key.casefold() in _AUTH_CONTAINER_KEYS and isinstance(child, dict):
            yield child_path, child
        else:
            yield from _auth_containers(child, child_path, depth + 1)


def _leaves(value: object, path: tuple[str, ...], depth: int = 0):
    if depth > _MAX_AUTH_DEPTH:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and len(key) <= 100:
                yield from _leaves(child, path + (key,), depth + 1)
    elif isinstance(value, list):
        for index, child in enumerate(value[:64]):
            yield from _leaves(child, path + (str(index),), depth + 1)
    else:
        yield path, value


def _location(path: tuple[str, ...]) -> str:
    escaped = (part.replace("~", "~0").replace("/", "~1") for part in path)
    return "/" + "/".join(escaped)


def _bounded_identity(value: object) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return None
    text = str(value)
    if not text or len(text) > 256 or text != text.strip():
        return None
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return text


def _session_claims(body: object):
    for container_path, container in _auth_containers(body):
        tokens = []
        subjects = []
        for path, value in _leaves(container, container_path):
            if not path:
                continue
            leaf = path[-1].casefold()
            if leaf in _TOKEN_KEYS and isinstance(value, str) and 1 <= len(value) <= 4096:
                try:
                    value.encode("utf-8")
                    encodable = True
                except UnicodeEncodeError:
                    encodable = False
                if (encodable and value == value.strip()
                        and not any(char.isspace() for char in value)):
                    tokens.append((value, _location(path)))
            if (leaf in _IDENTITY_LEAF_KEYS and len(path) >= 2
                    and path[-2].casefold() in _IDENTITY_PARENT_KEYS):
                subject = _bounded_identity(value)
                if subject is not None:
                    subjects.append((subject, _location(path)))
        if len(tokens) == 1 and len(subjects) == 1:
            yield tokens[0][0], subjects[0][0], tokens[0][1], subjects[0][1], "supported"
        elif len(tokens) > 1 or len(subjects) > 1:
            yield None, None, None, None, "ambiguous"
        elif tokens or subjects:
            yield None, None, None, None, "incomplete"


def _authorization_credential(entry: object) -> tuple[str | None, str]:
    request = entry.get("request") if isinstance(entry, dict) else None
    headers = request.get("headers") if isinstance(request, dict) else None
    if not isinstance(headers, list):
        return None, "absent"
    values = [
        item.get("value") for item in headers
        if isinstance(item, dict) and isinstance(item.get("name"), str)
        and item["name"].casefold() == "authorization"
    ]
    if not values:
        return None, "absent"
    if len(values) != 1 or not isinstance(values[0], str):
        return None, "ambiguous"
    parts = values[0].strip().split(None, 1)
    if len(parts) != 2 or parts[0].casefold() not in _AUTHORIZATION_SCHEMES:
        return None, "unsupported"
    credential = parts[1]
    if (not credential or len(credential) > 4096 or credential != credential.strip()
            or any(char.isspace() for char in credential)):
        return None, "ambiguous"
    return credential, "present"


def _has_cookie_context(entry: object) -> bool:
    request = entry.get("request") if isinstance(entry, dict) else None
    if not isinstance(request, dict):
        return False
    headers = request.get("headers")
    header_present = isinstance(headers, list) and any(
        isinstance(item, dict) and isinstance(item.get("name"), str)
        and item["name"].casefold() == "cookie"
        for item in headers
    )
    cookies = request.get("cookies")
    return header_present or (isinstance(cookies, list) and bool(cookies))


def reconstruct_principal_context(
    entries: list,
    finding_by_index: dict[int, dict],
) -> PrincipalContextResult:
    """Bind later Authorization requests to explicit successful session claims.

    A successful response must contain exactly one token and one explicitly
    named subject, principal, user, or account key under a ``session`` or
    ``authentication`` object. Token values are used only for an in-memory
    join and are never returned.
    """
    salt = secrets.token_bytes(32)

    def opaque_ref(prefix: str, kind: str, value: str) -> str:
        message = kind.encode() + b"\0" + value.encode("utf-8")
        digest = hmac.new(salt, message, hashlib.sha256).hexdigest()[:20]
        return f"{prefix}-{digest}"

    token_to_contexts: dict[str, set[tuple[str, str]]] = {}
    context_evidence: dict[tuple[str, str], dict[str, set[str]]] = {}
    authentication_status_evidence: dict[tuple[str, str], set[tuple[str, int]]] = {}
    ambiguous_authentication_response_count = 0
    incomplete_authentication_response_context_count = 0
    authentication_context_count = 0

    for index, entry in enumerate(entries):
        finding = finding_by_index.get(index)
        if not isinstance(finding, dict):
            continue
        response = entry.get("response") if isinstance(entry, dict) else None
        status = response.get("status") if isinstance(response, dict) else None
        if type(status) is not int or not 200 <= status < 300:
            continue
        body = _json_body(entry)
        if body is None:
            continue
        for token, subject, token_location, subject_location, claim_status in _session_claims(body):
            if claim_status == "ambiguous":
                ambiguous_authentication_response_count += 1
                continue
            if claim_status == "incomplete":
                incomplete_authentication_response_context_count += 1
                continue
            principal_ref = opaque_ref("P", "principal", subject)
            session_ref = opaque_ref("S", "session", token)
            context = (principal_ref, session_ref)
            token_to_contexts.setdefault(token, set()).add(context)
            evidence = context_evidence.setdefault(context, {
                "authentication_response_finding_ids": set(),
                "subject_locations": set(),
                "session_token_locations": set(),
                "authenticated_request_finding_ids": set(),
            })
            evidence["authentication_response_finding_ids"].add(finding["finding_id"])
            authentication_status_evidence.setdefault(context, set()).add(
                (finding["finding_id"], status)
            )
            evidence["subject_locations"].add(subject_location)
            evidence["session_token_locations"].add(token_location)
            authentication_context_count += 1

    observation_contexts = {}
    ambiguous_session_binding_count = 0
    unmatched_authorization_request_count = 0
    ambiguous_authorization_header_count = 0
    unsupported_authorization_scheme_count = 0
    cookie_context_unresolved_request_count = 0

    for index, entry in enumerate(entries):
        finding = finding_by_index.get(index)
        if not isinstance(finding, dict):
            continue
        token, state = _authorization_credential(entry)
        if state == "absent":
            if _has_cookie_context(entry):
                cookie_context_unresolved_request_count += 1
            continue
        if state == "ambiguous":
            ambiguous_authorization_header_count += 1
            continue
        if state == "unsupported":
            unsupported_authorization_scheme_count += 1
            continue
        contexts = token_to_contexts.get(token, set())
        if not contexts:
            unmatched_authorization_request_count += 1
            continue
        principal_refs = {item[0] for item in contexts}
        if len(principal_refs) != 1:
            ambiguous_session_binding_count += 1
            continue
        context = next(iter(contexts))
        finding_id = finding["finding_id"]
        observation_contexts[finding_id] = context
        context_evidence[context]["authenticated_request_finding_ids"].add(finding_id)

    safe_contexts = set()
    for contexts in token_to_contexts.values():
        if len({principal_ref for principal_ref, _session_ref in contexts}) == 1:
            safe_contexts.update(contexts)
    evidence_records = tuple(
        PrincipalContextEvidence(
            principal_ref=context[0],
            session_ref=context[1],
            authentication_response_finding_ids=tuple(sorted(values[
                "authentication_response_finding_ids"
            ])),
            authentication_response_statuses=tuple(sorted(
                authentication_status_evidence[context]
            )),
            subject_locations=tuple(sorted(values["subject_locations"])),
            session_token_locations=tuple(sorted(values["session_token_locations"])),
            authenticated_request_finding_ids=tuple(sorted(values[
                "authenticated_request_finding_ids"
            ])),
        )
        for context, values in sorted(context_evidence.items())
        if context in safe_contexts
    )
    diagnostics = {
        "authenticated_session_context_count": len(context_evidence),
        "authentication_response_claim_count": authentication_context_count,
        "principal_context_observation_count": len(observation_contexts),
        "ambiguous_authentication_response_count": ambiguous_authentication_response_count,
        "incomplete_authentication_response_context_count": (
            incomplete_authentication_response_context_count
        ),
        "ambiguous_session_binding_count": ambiguous_session_binding_count,
        "ambiguous_authorization_header_count": ambiguous_authorization_header_count,
        "unsupported_authorization_scheme_count": unsupported_authorization_scheme_count,
        "cookie_context_unresolved_request_count": cookie_context_unresolved_request_count,
        "unmatched_authorization_request_count": unmatched_authorization_request_count,
    }
    return PrincipalContextResult(
        tuple(sorted((finding_id, context[0], context[1])
                     for finding_id, context in observation_contexts.items())),
        evidence_records,
        diagnostics,
    )
