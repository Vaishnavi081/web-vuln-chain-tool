"""Deterministic bindings between recorded operations and the limited chain set.

This module does not infer endpoints from their names and does not call a model.
An application profile supplies request/response conventions where discovery
cannot establish them. The validator remains responsible for confirming the
final effect on the live target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from hashlib import sha256
import json
from urllib.parse import urlsplit

from config.settings import LIMITED_AUTOMATED_CHAIN_TYPES
from reasoning.hypothesis import Hypothesis
from reasoning.react_loop import (
    _chain_is_supported,
    _fallback_is_route_bound,
    _get_fallback_hypotheses,
)
from validation.principal_controls import ensure_chain_controls


CONTRACT_VERSIONS = {
    "mass_assignment_to_admin": "mass-assignment-admin-v1",
    "multi_session_idor_read": "cross-account-object-read-v1",
    "jwt_forgery_to_admin": "profile-bound-unsigned-jwt-read-v1",
}
_MAX_VALIDATION_REQUESTS = {
    # Complete contract step counts are family logic, independent of routes
    # and response-field conventions supplied by an application.
    "mass_assignment_to_admin": 3,
    # Seven workflow requests plus one clean unauthenticated same-object read.
    "multi_session_idor_read": 8,
    "jwt_forgery_to_admin": 3,
}
_ENDPOINT_TYPES = {
    "endpoint", "hidden_endpoint", "discovered_endpoint", "declared_endpoint",
}


def _route_pattern(route: str) -> re.Pattern | None:
    """Compile an observed OpenAPI or request-template route to a full matcher."""
    try:
        path = urlsplit(str(route)).path
    except ValueError:
        return None
    if not path.startswith("/"):
        return None
    pieces = []
    cursor = 0
    for match in re.finditer(r"\{\{?[A-Za-z_][A-Za-z0-9_]*\}?}", path):
        pieces.append(re.escape(path[cursor:match.start()]))
        pieces.append(r"[^/]+")
        cursor = match.end()
    pieces.append(re.escape(path[cursor:]))
    try:
        return re.compile("^" + "".join(pieces).rstrip("/") + r"/?$", re.IGNORECASE)
    except re.error:
        return None


@dataclass(frozen=True)
class OperationEvidence:
    """One structured operation observation with provenance and no body values."""
    operation_id: str
    route: str
    route_pattern: re.Pattern
    method: str | None
    request_fields: tuple[str, ...]
    response_fields: tuple[str, ...]
    status: int | None
    authentication_state: str
    operation_role: str | None
    field_semantics: tuple[tuple[str, str], ...]
    source: str
    finding: dict


@dataclass(frozen=True)
class EvidenceGraph:
    """Deterministic operation inventory used to bind chain prerequisites."""
    operations: tuple[OperationEvidence, ...]

    @classmethod
    def from_findings(cls, findings: list[dict]) -> "EvidenceGraph":
        operations = []
        for finding in findings:
            if not isinstance(finding, dict) or finding.get("type") not in _ENDPOINT_TYPES:
                continue
            try:
                route = urlsplit(str(finding.get("value") or "")).path
            except ValueError:
                continue
            pattern = _route_pattern(route)
            if pattern is None:
                continue
            detail = finding.get("detail") if isinstance(finding.get("detail"), dict) else {}
            method = str(detail.get("method") or "").upper() or None
            if method and method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
                continue
            request_fields = set()
            for key in ("input_names", "body_fields", "parameter_names"):
                values = detail.get(key) or []
                if isinstance(values, str):
                    values = [values]
                if isinstance(values, (list, tuple, set)):
                    request_fields.update(str(value) for value in values if isinstance(value, str))
            context = finding.get("response_context") if isinstance(finding.get("response_context"), dict) else {}
            response_fields = (detail.get("response_json_paths")
                               or context.get("response_json_paths")
                               or context.get("json_top_level_keys") or [])
            if isinstance(response_fields, str):
                response_fields = [response_fields]
            status = context.get("status")
            if type(status) is not int:
                status = None
            auth_state = "denied" if status in {401, 403} else (
                "accepted" if status in {200, 201, 202, 204} else "unknown"
            )
            semantics = detail.get("field_semantics") if isinstance(detail.get("field_semantics"), dict) else {}
            role = detail.get("operation_role")
            source = str(finding.get("source") or "unknown")
            stable = json.dumps({"route": route, "method": method,
                                 "source": source, "type": finding.get("type")},
                                sort_keys=True, separators=(",", ":"))
            operation_id = "O-" + sha256(stable.encode()).hexdigest()[:12]
            operations.append(OperationEvidence(
                operation_id=operation_id, route=route, route_pattern=pattern,
                method=method, request_fields=tuple(sorted(request_fields)),
                response_fields=tuple(sorted(str(item) for item in response_fields
                                             if isinstance(item, str))),
                status=status, authentication_state=auth_state, source=source,
                operation_role=role if isinstance(role, str) else None,
                field_semantics=tuple(sorted((str(key), str(value))
                                             for key, value in semantics.items())),
                finding=finding,
            ))
        operations.sort(key=lambda item: (item.route.casefold(), item.method or "",
                                          item.source, item.operation_id))
        return cls(tuple(operations))

    def bind(self, method: str, path: str) -> OperationEvidence | None:
        matches = self.matching(method, path)
        if self.binding_conflicts(matches):
            return None
        return matches[0] if matches else None

    def matching(self, method: str, path: str) -> list[OperationEvidence]:
        requested_method = str(method or "").upper()
        return [operation for operation in self.operations
                if operation.route_pattern.fullmatch(str(path or ""))
                and (operation.method is None or operation.method == requested_method)]

    @staticmethod
    def binding_conflicts(matches: list[OperationEvidence]) -> list[str]:
        # Multiple passive sources may describe one operation. Merge compatible
        # descriptions, but fail closed when explicit security metadata disagrees.
        roles = {item.operation_role for item in matches if item.operation_role}
        semantics: dict[str, set[str]] = {}
        for item in matches:
            for field_name, meaning in item.field_semantics:
                semantics.setdefault(field_name, set()).add(meaning)
        conflicts = []
        if len(roles) > 1:
            conflicts.append("operation roles disagree: " + ", ".join(sorted(roles)))
        for field_name, values in sorted(semantics.items()):
            if len(values) > 1:
                conflicts.append(
                    f"field semantics for {field_name} disagree: " + ", ".join(sorted(values))
                )
        return conflicts


def _role_conflicts(family: str, profile: dict, graph: EvidenceGraph) -> list[str]:
    """Reject a profile binding when imported operation roles contradict it.

    Profiles can supply a route contract when a spec has no security metadata.
    If a spec does label an operation, however, a conflicting label is evidence
    against using that route for the proposed chain.
    """
    if family == "mass_assignment_to_admin":
        expected = (
            (profile.get("register_path"), str(profile.get("register_method") or "POST").upper(), "registration"),
            (profile.get("login_path"), str(profile.get("login_method") or "POST").upper(), "authentication"),
            (profile.get("protected_path"), str(profile.get("protected_method") or "GET").upper(), "privileged_access"),
        )
    elif family == "multi_session_idor_read":
        workflow = profile.get("idor_workflow")
        if not isinstance(workflow, dict):
            return []
        expected = [
            (workflow.get("register_path"), "POST", "registration"),
            (workflow.get("login_path"), "POST", "authentication"),
        ]
        if workflow.get("create_mode") == "request":
            expected.append((workflow.get("create_path"), "POST", "object_create"))
        expected.append((workflow.get("object_path"), "GET", "object_read"))
    elif family == "jwt_forgery_to_admin":
        expected = (
            (profile.get("login_path"), str(profile.get("login_method") or "POST").upper(), "authentication"),
            (profile.get("protected_path"), str(profile.get("protected_method") or "GET").upper(), "privileged_access"),
        )
    else:
        return []

    conflicts = []
    for route, method, expected_role in expected:
        if not isinstance(route, str) or not route:
            continue
        matches = [operation for operation in graph.operations
                   if operation.route_pattern.fullmatch(route)
                   and (operation.method is None or operation.method == method)]
        actual_roles = {operation.operation_role for operation in matches
                        if operation.operation_role}
        if actual_roles and expected_role not in actual_roles:
            conflicts.append(
                f"{method} {route}: observed role {', '.join(sorted(actual_roles))} "
                f"conflicts with required {expected_role}"
            )
    return conflicts


def _all_steps_bound(hypothesis: Hypothesis, graph: EvidenceGraph) -> tuple[bool, list[OperationEvidence]]:
    bindings = []
    for step in hypothesis.steps:
        if not isinstance(step, dict):
            return False, bindings
        if step.get("action") == "forge_jwt":
            continue
        method = str(step.get("method") or "").upper()
        path = str(step.get("path") or "")
        match = graph.bind(method, path)
        if match is None:
            return False, bindings
        bindings.append(match)
    return bool(bindings), bindings


def _complete_contract(hypothesis: Hypothesis, profile: dict,
                       operations: list[OperationEvidence]) -> bool:
    """Require the complete end effect for each currently automated family."""
    if hypothesis.chain_type == "jwt_forgery_to_admin":
        workflow = profile.get("jwt_workflow")
        if not isinstance(workflow, dict) or len(hypothesis.steps) != 4 or len(operations) != 3:
            return False
        login_step, baseline_step, forge_step, protected_step = hypothesis.steps
        return (
            login_step.get("path") == profile.get("login_path")
            and str(login_step.get("method") or "").upper()
            == str(profile.get("login_method") or "").upper()
            and login_step.get("extract", {}).get("ordinary_session_token")
            == workflow.get("token_path")
            and baseline_step.get("path") == profile.get("protected_path")
            and str(baseline_step.get("method") or "").upper()
            == str(profile.get("protected_method") or "").upper()
            and baseline_step.get("principal_control") == "privilege_denied"
            and baseline_step.get("expect", {}).get("status_in")
            == workflow.get("baseline_denial_statuses")
            and forge_step.get("action") == "forge_jwt"
            and forge_step.get("strategy") == workflow.get("strategy")
            and forge_step.get("overrides") == workflow.get("claim_overrides")
            and protected_step.get("path") == baseline_step.get("path")
            and protected_step.get("method") == baseline_step.get("method")
            and protected_step.get("principal_control_target") is True
            and protected_step.get("expect", {}).get("status_in")
            == workflow.get("success_statuses")
            and protected_step.get("confirm") == workflow.get("confirmation")
        )
    if hypothesis.chain_type == "mass_assignment_to_admin":
        registration_assertion = profile.get("registration_assertion")
        admin_confirmation = profile.get("admin_confirmation")
        if len(hypothesis.steps) < 3 or len(operations) != len(hypothesis.steps):
            return False
        expected_operations = (
            ("register_path", "register_method", "POST"),
            ("login_path", "login_method", "POST"),
            ("protected_path", "protected_method", "GET"),
        )
        for index, (path_key, method_key, default_method) in enumerate(expected_operations):
            expected_path = profile.get(path_key)
            expected_method = str(profile.get(method_key) or default_method).upper()
            actual_path = hypothesis.steps[index].get("path")
            try:
                expected_route = urlsplit(str(expected_path)).path.rstrip("/").casefold()
                actual_route = urlsplit(str(actual_path)).path.rstrip("/").casefold()
            except ValueError:
                return False
            if (not expected_path or actual_route != expected_route
                    or str(hypothesis.steps[index].get("method") or "").upper() != expected_method):
                return False
        registration_fields = set(profile.get("registration_fields", ()))
        login_fields = set(profile.get("login_fields", ()))
        registration_fields.update(operations[0].request_fields)
        login_fields.update(operations[1].request_fields)
        registration_body = hypothesis.steps[0].get("body")
        login_body = hypothesis.steps[1].get("body")
        if not isinstance(registration_body, dict) or not isinstance(login_body, dict):
            return False
        if (not set(registration_body).issubset(registration_fields)
                or not set(login_body).issubset(login_fields)):
            return False
        profile_privilege_fields = set(profile.get("privilege_fields", ()))
        privilege_values = profile.get("privilege_values", {})
        if not isinstance(privilege_values, dict):
            return False
        semantic_fields = {
            field for operation in operations
            for field, semantic in operation.field_semantics
            if semantic in {"privilege", "authorization_level"}
        }
        configured_privilege_fields = (profile_privilege_fields | semantic_fields) & set(privilege_values)
        if not configured_privilege_fields:
            return False
        if not any(registration_body.get(field) == privilege_values[field]
                   for field in configured_privilege_fields):
            return False
        if not (set(registration_body) & (profile_privilege_fields | semantic_fields)):
            return False
        return (
            isinstance(registration_assertion, dict) and bool(registration_assertion)
            and isinstance(admin_confirmation, dict)
            and (bool(admin_confirmation.get("json_equals"))
                 or admin_confirmation.get("body_differs_from_unauthenticated") is True)
            and hypothesis.steps[-1].get("confirm") == admin_confirmation
        )
    if hypothesis.chain_type == "multi_session_idor_read":
        workflow = profile.get("idor_workflow")
        if (not isinstance(workflow, dict) or len(hypothesis.steps) < 5
                or len(operations) != len(hypothesis.steps)):
            return False
        registrations = [step for step in hypothesis.steps
                         if isinstance(step, dict)
                         and str(step.get("step_id", "")).endswith("REGISTER")]
        allowed_registration_fields = {
            workflow.get("identity_field"), workflow.get("password_field"),
        }
        repeat_field = profile.get("registration_repeat_field")
        if isinstance(repeat_field, str):
            allowed_registration_fields.add(repeat_field)
        privilege_fields = set(profile.get("privilege_fields", ()))
        if (len(registrations) != 2
                or {step.get("principal_label") for step in registrations} != {"owner", "actor"}
                or any(not isinstance(step.get("body"), dict)
                       or not set(step["body"]).issubset(allowed_registration_fields)
                       or set(step["body"]) & privilege_fields
                       for step in registrations)):
            return False
        final_confirm = hypothesis.steps[-1].get("confirm")
        equals = final_confirm.get("json_equals") if isinstance(final_confirm, dict) else None
        differs = final_confirm.get("json_not_equals") if isinstance(final_confirm, dict) else None
        owner_path = workflow.get("owner_id_path")
        if (not isinstance(equals, dict) or not isinstance(differs, dict)
                or owner_path not in equals or owner_path not in differs
                or equals[owner_path] == differs[owner_path]):
            return False
        if workflow.get("create_mode") == "request":
            marker_path = workflow.get("marker_path")
            if marker_path not in (equals or {}):
                return False
        return True
    return False


def generate_deterministic_hypotheses(
    findings: list[dict], *, profile: str = "generic",
    target_chains: list[str] | None = None,
) -> list[Hypothesis]:
    hypotheses, _ = evaluate_deterministic_contracts(
        findings, profile=profile, target_chains=target_chains,
    )
    return hypotheses


def validation_request_reserve(target_chains: list[str] | None = None) -> int:
    """Return the upper bound for requests needed by selected chain contracts."""
    selected = set(target_chains or LIMITED_AUTOMATED_CHAIN_TYPES)
    return sum(_MAX_VALIDATION_REQUESTS[family]
               for family in selected if family in _MAX_VALIDATION_REQUESTS)


def evaluate_deterministic_contracts(
    findings: list[dict], *, profile: str = "generic",
    target_chains: list[str] | None = None,
) -> tuple[list[Hypothesis], list[dict]]:
    """Build the limited-scope hypotheses from the same evidence deterministically.

    The profile and finding order are normalized before binding. Plans that use
    guessed routes, incomplete chain effects, or unobserved operations abstain.
    Runtime test credentials are generated separately by the existing validator.
    Return a concise diagnostic for every selected family, including abstentions.
    """
    from config.profiles import get_profile

    normalized = [item for item in (findings or []) if isinstance(item, dict)]
    normalized.sort(key=lambda item: (
        str(item.get("value") or "").casefold(),
        str((item.get("detail") or {}).get("method", "")).upper()
        if isinstance(item.get("detail"), dict) else "",
        str(item.get("source") or ""), str(item.get("type") or ""),
    ))
    selected = set(LIMITED_AUTOMATED_CHAIN_TYPES if target_chains is None else target_chains)
    # Keep the callable contract catalog broader than the unattended gate.
    # The main CLI passes only LIMITED_AUTOMATED_CHAIN_TYPES; callers that
    # explicitly request a non-automated contract may inspect it separately.
    selected.intersection_update(CONTRACT_VERSIONS)
    if not selected or not normalized:
        diagnostics = [{
            "family": family, "state": "abstained",
            "reason": "No structured route observations were available.",
            "missing": ["route and method observations"],
        } for family in sorted(selected)]
        return [], diagnostics

    profile_spec = get_profile(profile)
    graph = EvidenceGraph.from_findings(normalized)
    fallbacks = _get_fallback_hypotheses(normalized, profile=profile)
    result = []
    diagnostics = []
    for family in sorted(selected):
        missing = []
        if family == "mass_assignment_to_admin":
            for key in ("register_path", "login_path", "protected_path",
                        "registration_assertion", "admin_confirmation"):
                if not profile_spec.get(key):
                    missing.append(f"profile.{key}")
            if not isinstance(profile_spec.get("privilege_values"), dict) or not profile_spec["privilege_values"]:
                missing.append("profile.privilege_values")
            expected = (
                ("register_path", "register_method", "POST"),
                ("login_path", "login_method", "POST"),
                ("protected_path", "protected_method", "GET"),
            )
        elif family == "multi_session_idor_read":
            workflow = profile_spec.get("idor_workflow")
            if not isinstance(workflow, dict):
                missing.append("profile.idor_workflow")
                expected = ()
            else:
                expected = (("register_path", "POST"), ("login_path", "POST"))
                if workflow.get("create_mode") == "request":
                    expected += (("create_path", "POST"),)
                expected += (("object_path", "GET"),)
        else:
            workflow = profile_spec.get("jwt_workflow")
            if not isinstance(workflow, dict):
                missing.append("profile.jwt_workflow")
                expected = ()
            else:
                expected = (
                    ("login_path", "login_method", "POST"),
                    ("protected_path", "protected_method", "GET"),
                )

        if family == "mass_assignment_to_admin":
            expected_routes = [
                (profile_spec.get(path_key), str(profile_spec.get(method_key) or default).upper())
                for path_key, method_key, default in expected
            ]
        elif family == "multi_session_idor_read":
            workflow = profile_spec.get("idor_workflow")
            expected_routes = [
                (workflow.get(path_key), method) for path_key, method in expected
            ] if isinstance(workflow, dict) else []
        else:
            expected_routes = [
                (profile_spec.get(path_key),
                 str(profile_spec.get(method_key) or default).upper())
                for path_key, method_key, default in expected
            ]

        missing_operations = []
        for path, method in expected_routes:
            if not isinstance(path, str) or not path:
                continue
            if graph.bind(method, path) is None:
                missing_operations.append(f"{method} {path}")
                for conflict in graph.binding_conflicts(graph.matching(method, path)):
                    missing.append(f"conflicting operation metadata for {method} {path}: {conflict}")
        role_conflicts = _role_conflicts(family, profile_spec, graph)
        missing.extend(f"conflicting operation metadata: {item}" for item in role_conflicts)
        if missing_operations:
            missing.extend(f"observed operation {operation}" for operation in missing_operations)

        hypothesis = fallbacks.get(family)
        if hypothesis is None:
            missing.append("complete workflow binding")
        elif not _chain_is_supported(family, normalized, profile):
            if not missing_operations and not missing:
                missing.append("profile and observed operation semantics")
        elif not _fallback_is_route_bound(hypothesis, normalized):
            missing.append("every planned request must bind to an observed route")
        if missing:
            diagnostics.append({
                "family": family, "state": "abstained",
                "reason": "Required evidence or profile details are missing.",
                "missing": sorted(set(missing)),
            })
            continue

        if hypothesis is None:
            # Kept as a defensive guard if a future workflow has no fallback.
            diagnostics.append({
                "family": family, "state": "abstained",
                "reason": "No complete workflow could be bound.",
                "missing": ["complete workflow binding"],
            })
            continue
        hypothesis.steps = ensure_chain_controls(hypothesis.chain_type, hypothesis.steps)
        bound, operation_evidence = _all_steps_bound(hypothesis, graph)
        if not bound:
            diagnostics.append({
                "family": family, "state": "abstained",
                "reason": "At least one planned request lacks matching operation evidence.",
                "missing": ["operation binding for every request step"],
            })
            continue
        if not _complete_contract(hypothesis, profile_spec, operation_evidence):
            diagnostics.append({
                "family": family, "state": "abstained",
                "reason": "The final effect check is incomplete or conflicts with the chain contract.",
                "missing": ["complete final-effect assertion"],
            })
            continue
        hypothesis.source = "deterministic_contract"
        hypothesis.confidence = 0.0  # No model probability is assigned.
        hypothesis.findings_used = list({
            operation.operation_id: operation.finding for operation in operation_evidence
        }.values())
        hypothesis.react_trace.append({
            "event": "deterministic_contract_match",
            "contract_id": CONTRACT_VERSIONS[family],
            "operation_evidence": [{
                "operation_id": operation.operation_id,
                "route": operation.route,
                "method": operation.method,
                "source": operation.source,
                "request_fields": list(operation.request_fields),
                "response_fields": list(operation.response_fields),
                "status": operation.status,
                "authentication_state": operation.authentication_state,
                "operation_role": operation.operation_role,
                "field_semantics": dict(operation.field_semantics),
            } for operation in operation_evidence],
        })
        result.append(hypothesis)
        diagnostics.append({
            "family": family, "state": "ready",
            "reason": "All required operations and final-effect checks are bound.",
            "missing": [],
        })
    return result, diagnostics
