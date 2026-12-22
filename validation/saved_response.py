"""Bounded response projections and exclusive offline response sources."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from typing import Protocol

import requests

from config.redaction import redact_sensitive_text


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}$")
_SENSITIVE_PATH = re.compile(
    r"(?:token|secret|password|passwd|credential|authorization|cookie|api[_-]?key|"
    r"email|author|identity|name|phone|address)", re.I,
)
_EMAIL_VALUE = re.compile(r"\b[^\s@]+@[^\s@]+\.[^\s@]+\b")
_SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "x-auth-token",
}
_MAX_JSON_BYTES = 32768
_MAX_JSON_NODES = 2048
_MAX_JSON_DEPTH = 10
_ABSENT_HEADER = "<saved-response-absent>"


class ReplayMiss(RuntimeError):
    """A saved response is absent, already consumed, or incomplete for a step."""

    def __init__(self, candidate_id: str, step_id: str, reason: str = "record unavailable"):
        self.candidate_id = candidate_id
        self.step_id = step_id
        self.reason = reason
        super().__init__(f"ReplayMiss(candidate_id={candidate_id}, step_id={step_id}): {reason}")


@dataclass(frozen=True)
class SavedResponse:
    candidate_id: str
    step_id: str
    status: int
    headers: dict[str, str]
    json_subset: dict | list | None
    captured_at: str
    source: str
    body_bytes_sha256: str

    def __post_init__(self):
        if not isinstance(self.candidate_id, str) or not self.candidate_id.strip():
            raise ValueError("SavedResponse candidate_id must be nonempty text")
        if not isinstance(self.step_id, str) or not self.step_id.strip():
            raise ValueError("SavedResponse step_id must be nonempty text")
        if type(self.status) is not int or not 100 <= self.status <= 599:
            raise ValueError("SavedResponse status must be an HTTP status code")
        if not isinstance(self.headers, dict) or any(
                not isinstance(name, str) or not _HEADER_NAME.fullmatch(name)
                or name.lower() in _SENSITIVE_HEADERS
                or not isinstance(value, str) or len(value) > 4096
                for name, value in self.headers.items()):
            raise ValueError("SavedResponse headers must be a bounded string mapping")
        if self.json_subset is not None:
            if not isinstance(self.json_subset, (dict, list)):
                raise ValueError("SavedResponse json_subset must be an object, array or null")
            if _json_node_count(self.json_subset) > _MAX_JSON_NODES:
                raise ValueError("SavedResponse json_subset exceeds its item limit")
            encoded = json.dumps(self.json_subset, ensure_ascii=False, allow_nan=False,
                                 separators=(",", ":"))
            if len(encoded.encode("utf-8")) > _MAX_JSON_BYTES:
                raise ValueError("SavedResponse json_subset exceeds its size limit")
        if not isinstance(self.captured_at, str):
            raise ValueError("SavedResponse captured_at must be ISO-8601 text")
        try:
            parsed = datetime.fromisoformat(self.captured_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("SavedResponse captured_at must be ISO-8601 text") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("SavedResponse captured_at must include a timezone")
        if not isinstance(self.source, str) or not re.fullmatch(
                r"(?:live|fixture):[^\s:][^\s]{0,127}", self.source):
            raise ValueError("SavedResponse source must be live:<run_id> or fixture:<name>")
        if not isinstance(self.body_bytes_sha256, str) or not _SHA256.fullmatch(
                self.body_bytes_sha256):
            raise ValueError("SavedResponse body_bytes_sha256 must be lowercase SHA-256")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict) -> "SavedResponse":
        expected = {"candidate_id", "step_id", "status", "headers", "json_subset",
                    "captured_at", "source", "body_bytes_sha256"}
        if not isinstance(value, dict) or set(value) != expected:
            raise ValueError("SavedResponse record has missing or unexpected fields")
        return cls(**value)


class ResponseSource(Protocol):
    """The validator's only HTTP response boundary."""

    def request(self, candidate_id: str, step_id: str, method: str, url: str,
                *, step: dict, **kwargs) -> requests.Response: ...


class LiveResponseSource:
    """Adapt a scope-controlled requests session to the response source API."""

    def __init__(self, session: requests.Session):
        self.session = session

    def request(self, candidate_id: str, step_id: str, method: str, url: str,
                *, step: dict, **kwargs) -> requests.Response:
        return self.session.request(method, url, **kwargs)


class SavedResponseSource:
    """Return saved responses by candidate and step; never falls back to HTTP."""

    def __init__(self, candidate_id: str, responses):
        if not isinstance(candidate_id, str) or not candidate_id.strip():
            raise ValueError("SavedResponseSource candidate_id must be nonempty")
        self.candidate_id = candidate_id
        self._records = {}
        self._consumed = set()
        for raw in responses:
            record = raw if isinstance(raw, SavedResponse) else SavedResponse.from_dict(raw)
            if record.candidate_id != candidate_id:
                raise ValueError("SavedResponse candidate ID does not match its source")
            if record.step_id in self._records:
                raise ValueError("SavedResponse contains a duplicate step_id")
            self._records[record.step_id] = record

    def request(self, candidate_id: str, step_id: str, method: str, url: str,
                *, step: dict, **kwargs) -> requests.Response:
        if candidate_id != self.candidate_id:
            raise ReplayMiss(candidate_id, step_id, "candidate ID does not match source")
        record = self._records.get(step_id)
        if record is None or step_id in self._consumed:
            raise ReplayMiss(candidate_id, step_id)
        try:
            covered = _projection_covers_step(record.json_subset, step)
        except ValueError as exc:
            raise ReplayMiss(candidate_id, step_id, str(exc)) from None
        if not covered:
            raise ReplayMiss(candidate_id, step_id, "record lacks a referenced JSON projection")
        referenced_headers = _referenced_header_names(step)
        record_header_names = {name.lower() for name in record.headers}
        if not referenced_headers.issubset(record_header_names):
            raise ReplayMiss(candidate_id, step_id, "record lacks a referenced header projection")
        if any(name not in referenced_headers for name in record_header_names):
            raise ReplayMiss(candidate_id, step_id, "record contains an unreferenced response header")
        self._consumed.add(step_id)
        response = requests.Response()
        response.status_code = record.status
        response.headers.update({name: value for name, value in record.headers.items()
                                 if value != _ABSENT_HEADER})
        response.url = url
        response.request = requests.Request(method=method, url=url).prepare()
        if record.json_subset is None:
            response._content = b""
        else:
            response._content = json.dumps(
                record.json_subset, ensure_ascii=False, allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        response._content_consumed = True
        return response


class SavedResponseRecorder:
    """Capture only assertion-referenced response projections after approval."""

    def __init__(self, candidate_id: str, *, source: str):
        if not isinstance(candidate_id, str) or not candidate_id.strip():
            raise ValueError("SavedResponseRecorder candidate_id must be nonempty")
        if not isinstance(source, str):
            raise ValueError("SavedResponseRecorder source must be text")
        # Validate source shape before any response is recorded.
        SavedResponse(candidate_id, "initialization", 200, {}, None,
                      datetime.now(timezone.utc).isoformat(), source, "0" * 64)
        self.candidate_id = candidate_id
        self.source = source
        self.records: list[SavedResponse] = []
        self.capture_errors: list[dict] = []

    def capture(self, step_id: str, response: requests.Response, step: dict) -> SavedResponse | None:
        try:
            headers = _project_headers(response.headers, step)
            json_subset = _project_json(response, step)
            record = SavedResponse(
                candidate_id=self.candidate_id,
                step_id=step_id,
                status=response.status_code,
                headers=headers,
                json_subset=json_subset,
                captured_at=datetime.now(timezone.utc).isoformat(),
                source=self.source,
                body_bytes_sha256=sha256(response.content).hexdigest(),
            )
        except (TypeError, ValueError, OverflowError) as exc:
            self.capture_errors.append({"step_id": step_id,
                                        "reason": f"{type(exc).__name__}: response projection unavailable"})
            return None
        if any(existing.step_id == step_id for existing in self.records):
            self.capture_errors.append({"step_id": step_id, "reason": "duplicate_step_id"})
            return None
        self.records.append(record)
        return record


def _json_node_count(value, depth=0):
    if depth > _MAX_JSON_DEPTH:
        return _MAX_JSON_NODES + 1
    if isinstance(value, dict):
        return 1 + sum(_json_node_count(key, depth + 1) + _json_node_count(item, depth + 1)
                       for key, item in value.items())
    if isinstance(value, list):
        return 1 + sum(_json_node_count(item, depth + 1) for item in value)
    if value is None or type(value) in (str, int, float, bool):
        return 1
    return _MAX_JSON_NODES + 1


def _referenced_json_paths(step: dict) -> tuple[list[str], list[dict]]:
    paths = []
    arrays = []
    for assertion in (step.get("expect"), step.get("confirm")):
        if not isinstance(assertion, dict):
            continue
        path = assertion.get("json_has")
        if isinstance(path, str):
            paths.append(path)
        for key in ("json_equals", "json_not_equals"):
            comparisons = assertion.get(key)
            if isinstance(comparisons, dict):
                paths.extend(name for name in comparisons if isinstance(name, str))
        spec = assertion.get("json_array_contains")
        if isinstance(spec, dict) and isinstance(spec.get("path"), str):
            arrays.append(spec)
            paths.append(spec["path"])
    extract = step.get("extract")
    if isinstance(extract, dict):
        paths.extend(path for path in extract.values() if isinstance(path, str))
    unique = list(dict.fromkeys(paths))
    if any(not path or len(path) > 256 or any(not part for part in path.split("."))
           or any(_SENSITIVE_PATH.search(part)
                                              for part in path.split("."))
           for path in unique):
        raise ValueError("sensitive or invalid JSON path cannot be captured")
    unsupported = {
        "body_contains", "body_does_not_contain", "body_regex", "body_differs_from",
        "body_differs_from_unauthenticated",
    }
    if any(isinstance(assertion, dict) and unsupported.intersection(assertion)
           for assertion in (step.get("expect"), step.get("confirm"))):
        raise ValueError("body-text assertions are outside the SavedResponse projection")
    if step.get("extract_regex") or step.get("extract_cookie"):
        raise ValueError("regex or cookie extraction is outside the SavedResponse projection")
    return unique, arrays


def _dig_json(value, path):
    current = value
    for segment in path.split("."):
        if isinstance(current, list):
            try:
                current = current[int(segment)]
            except (ValueError, IndexError):
                return None
        elif isinstance(current, dict):
            if segment not in current:
                return None
            current = current[segment]
        else:
            return None
    return current


def _set_json_path(root, path, value):
    parts = path.split(".")
    current = root
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        next_is_index = not last and parts[index + 1].isdigit()
        if isinstance(current, list):
            if not part.isdigit() or int(part) > 1000:
                raise ValueError("referenced JSON array index exceeds projection limit")
            slot = int(part)
            while len(current) <= slot:
                current.append(None)
            if last:
                current[slot] = value
            else:
                if current[slot] is None:
                    current[slot] = [] if next_is_index else {}
                current = current[slot]
        else:
            if last:
                current[part] = value
            else:
                current.setdefault(part, [] if next_is_index else {})
                current = current[part]


def _project_json(response: requests.Response, step: dict):
    paths, arrays = _referenced_json_paths(step)
    if not paths:
        return None
    try:
        body = response.json()
    except (ValueError, TypeError):
        body = None
    if body is None:
        projected = {}
        for path in paths:
            if path not in {spec.get("path") for spec in arrays}:
                _set_json_path(projected, path, None)
        for spec in arrays:
            _set_json_path(projected, spec["path"], [])
        return projected
    projected = {}
    array_paths = {spec["path"] for spec in arrays}
    for path in paths:
        if path in array_paths:
            continue
        _set_json_path(projected, path, _dig_json(body, path))
    for spec in arrays:
        array_path = spec["path"]
        values = _dig_json(body, array_path)
        keys = list(spec.get("match", {})) if isinstance(spec.get("match"), dict) else []
        rows = []
        if isinstance(values, list):
            if len(values) > 100:
                raise ValueError("referenced JSON array exceeds projection item limit")
            for item in values:
                if isinstance(item, dict):
                    rows.append({key: _safe_project_value(item[key]) for key in keys
                                 if key in item})
        _set_json_path(projected, array_path, rows)
    _validate_projection_values(projected)
    return projected


def _project_headers(headers, step):
    names = _referenced_header_names(step)
    if len(names) > 32:
        raise ValueError("too many referenced response headers")
    result = {}
    for name in names:
        if name in _SENSITIVE_HEADERS:
            raise ValueError("sensitive response header cannot be captured")
        value = next((value for key, value in headers.items() if str(key).lower() == name), None)
        if value is None:
            result[name] = _ABSENT_HEADER
        else:
            text = str(value)[:4096]
            if redact_sensitive_text(text) != text or _EMAIL_VALUE.search(text):
                raise ValueError("sensitive response header value cannot be captured")
            result[name] = text
    return result


def _referenced_header_names(step):
    names = set()
    for assertion in (step.get("expect"), step.get("confirm")):
        if isinstance(assertion, dict):
            for field in ("header_has", "header_does_not_contain", "header_matches"):
                if isinstance(assertion.get(field), dict):
                    names.update(str(name).lower() for name in assertion[field])
    extract = step.get("extract_header")
    if isinstance(extract, dict):
        for value in extract.values():
            name = value.get("header") if isinstance(value, dict) else value
            if isinstance(name, str) and name:
                names.add(name.lower())
    return names


def _safe_project_value(value):
    if isinstance(value, (dict, list)):
        _validate_projection_values(value)
        return value
    if isinstance(value, str) and (
            redact_sensitive_text(value) != value or _EMAIL_VALUE.search(value)):
        raise ValueError("sensitive JSON value cannot be captured")
    return value


def _validate_projection_values(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or _SENSITIVE_PATH.search(key):
                raise ValueError("sensitive JSON field cannot be captured")
            _validate_projection_values(item)
    elif isinstance(value, list):
        for item in value:
            _validate_projection_values(item)
    elif isinstance(value, str) and (
            redact_sensitive_text(value) != value or _EMAIL_VALUE.search(value)):
        raise ValueError("sensitive JSON value cannot be captured")


def _projection_covers_step(projection, step):
    paths, arrays = _referenced_json_paths(step)
    if not paths:
        return True
    if projection is None:
        return False
    array_paths = {spec["path"] for spec in arrays}
    return all(_path_is_projected(projection, path) for path in paths if path not in array_paths) and all(
        _path_is_projected(projection, path) for path in array_paths
    )


def _path_is_projected(value, path):
    current = value
    for segment in path.split("."):
        if isinstance(current, list):
            if not segment.isdigit() or int(segment) >= len(current):
                return False
            current = current[int(segment)]
        elif isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            return False
    return True
