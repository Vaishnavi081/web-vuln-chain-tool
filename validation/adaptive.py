"""Stepwise validation for live targets.

The regular validator executes a complete hypothesis in one call. This module
uses the same request engine one step at a time so each response can update
state, findings, and the next decision. Repairs are deliberately deterministic
and bounded. The language model remains a planner, while the executor owns
request safety and evidence collection.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Callable
from urllib.parse import urlsplit

import requests
from config.scope import ScopeContract, scoped_session

from reasoning.hypothesis import Hypothesis
from validation.validator import (
    _has_confirmation_evidence,
    _redact_values,
    _run_steps,
)
from validation.discovery import (
    contains_flag_pattern, extract_response_references, json_top_level_keys,
)
from validation.principal_controls import chain_control_issue, principal_summary
from reasoning.llm_client import ask_llm
from reasoning.react_loop import (
    _extract_json,
    _sanitize_steps,
    _ensure_login_steps_have_email,
    _bind_bounded_upload_payload,
)
from reasoning.route_constraints import observed_route_paths, route_is_observed, route_path


PROBE_ONLY = {
    "python_eval_to_rce": "Bounded arithmetic evaluation observed; OS command execution remains unverified",
    "ssti_to_rce": "Template probe matched; command execution remains unverified",
    "insecure_deserialization_to_rce": "Deserialization probe completed; command execution remains unverified",
    "race_condition_to_privilege": "Sequential baseline completed; concurrent state change remains unverified",
}

_DISCOVERY_LIMIT = 20
_MAX_REACT_DECISIONS = 3

_REPAIR_STEP_KEYS = frozenset({
    "path", "method", "headers", "params", "body_format", "expect",
    "confirm", "extract", "allow_redirects",
})
_PAYLOAD_STEP_KEYS = frozenset({"body", "files"})


@dataclass
class AdaptiveResult:
    success: bool
    context: dict[str, Any]
    evidence: list[dict]
    findings: list[dict]


def _observation_finding(evidence: dict) -> dict:
    """Turn one HTTP observation into a normalized finding-like record."""
    status = evidence.get("status_code")
    url = evidence.get("url", "")
    body = evidence.get("body_preview", "")
    headers = evidence.get("headers", {})
    markers = []
    lowered = body.lower()
    for marker in ("token", "csrf", "graphql", "admin", "secret", "error"):
        if marker in lowered:
            markers.append(marker)
    if evidence.get("flag_pattern") or contains_flag_pattern(body):
        markers.append("flag_pattern")
    references = evidence.get("discovered_references")
    if references is None:
        references = extract_response_references(body, url)
    return {
        "type": "live_response",
        "value": url,
        "source": "adaptive_validator",
        "severity": "info" if evidence.get("ok") else "low",
        "detail": {
            "status": status,
            "markers": markers,
            "discovered_references": references,
            "header_names": sorted(str(k).lower() for k in headers),
            "json_top_level_keys": json_top_level_keys(body),
            "body_preview": body,
        },
    }


def _repair_candidates(step: dict, observation: dict) -> list[dict]:
    """Return safe, deterministic alternatives for a failed request.

    Only read-only requests are retried automatically. State-changing requests
    need an explicit retry_safe flag in their workflow.
    """
    method = str(step.get("method", "GET")).upper()
    if method not in {"GET", "HEAD", "OPTIONS"} and not step.get("retry_safe"):
        return []

    status = observation.get("status_code")
    candidates = []
    if status in (400, 415) and isinstance(step.get("body"), (dict, list)):
        alternative = dict(step)
        current = str(alternative.get("body_format", "json")).lower()
        alternative["body_format"] = "form" if current != "form" else "json"
        headers = dict(alternative.get("headers") or {})
        headers.pop("Content-Type", None)
        alternative["headers"] = headers
        candidates.append(alternative)
    return candidates


def _discovered_retry_candidates(step: dict, observation: dict,
                                 discovered: list[dict], attempted_urls: set[str]) -> list[dict]:
    """Return at most one safe route substitution from prior HTML evidence.

    This is intentionally narrower than a crawler: only read-only steps may be
    substituted, only same-method form references are eligible, and a route is
    never tried twice in one hypothesis. A discovered route is still only an
    observation; its original assertion must pass before the workflow proceeds.
    """
    if observation.get("status_code") not in (403, 404):
        return []
    method = str(step.get("method", "GET")).upper()
    if method not in {"GET", "HEAD", "OPTIONS"}:
        return []

    parameter_names = set()
    if isinstance(step.get("params"), dict):
        parameter_names.update(str(key) for key in step["params"])
    if isinstance(step.get("body"), dict):
        parameter_names.update(str(key) for key in step["body"])

    for reference in discovered:
        kind = str(reference.get("kind", ""))
        if kind not in {"link", "form"}:
            continue
        target = str(reference.get("url", ""))
        if not target or target in attempted_urls:
            continue
        if kind == "form":
            if str(reference.get("method", "GET")).upper() != method:
                continue
            input_names = {str(name) for name in reference.get("input_names", [])}
            if parameter_names and not parameter_names.issubset(input_names):
                continue
        candidate = dict(step)
        candidate["path"] = target
        candidate["discovery_retry"] = True
        return [candidate]
    return []


def _record_observations(observations: list[dict], live_findings: list[dict],
                         discovered: list[dict], discovered_keys: set[tuple]) -> None:
    """Add normalized response and bounded endpoint findings in document order."""
    for observation in observations:
        if observation.get("status_code") is None:
            continue
        finding = _observation_finding(observation)
        live_findings.append(finding)
        for reference in finding["detail"].get("discovered_references", []):
            key = (
                str(reference.get("kind")), str(reference.get("url")),
                str(reference.get("method", "GET")),
                tuple(reference.get("input_names", [])),
            )
            if key in discovered_keys or len(discovered) >= _DISCOVERY_LIMIT:
                continue
            discovered_keys.add(key)
            discovered.append(reference)
            live_findings.append({
                "type": "discovered_endpoint",
                "value": reference["url"],
                "source": "adaptive_validator",
                "severity": "info",
                "detail": {
                    "discovered_from": observation.get("url", ""),
                    "reference_kind": reference.get("kind"),
                    "method": reference.get("method", "GET"),
                    "input_names": reference.get("input_names", []),
                        "enctype": reference.get("enctype", ""),
                        "file_input_names": reference.get("file_input_names", []),
                },
            })


def _llm_repair_steps(hypothesis: Hypothesis, failed_step: dict,
                      remaining_steps: list[dict], observation: dict,
                      profile: str) -> tuple[list[dict] | None, str]:
    """Ask the model for one bounded replacement plan after local repair fails."""
    observed_routes = observed_route_paths(hypothesis.findings_used)
    prompt = {
        "task": "repair_one_authorized_http_workflow",
        "chain_type": hypothesis.chain_type,
        "failed_step": failed_step,
        "remaining_steps": remaining_steps,
        "observation": observation,
        "findings": hypothesis.findings_used[-40:],
        "observed_routes": sorted(observed_routes),
        "rules": [
            "Return JSON only with keys reasoning and steps.",
            "Return at most three replacement steps.",
            "Every replacement HTTP path must exactly match one observed_routes path.",
            "Do not use a route that is absent from recon output, even if it is known for the product.",
            "Preserve already extracted variables such as {{token}}.",
            "Do not repeat a failed request unchanged.",
            "Do not claim confirmation without an explicit confirm assertion.",
        ],
    }
    try:
        parsed = _extract_json(ask_llm(json.dumps(prompt, indent=2), max_tokens=1800, retries=1))
        if not parsed or not isinstance(parsed.get("steps"), list) or not parsed["steps"]:
            return None, "LLM repair returned no executable steps"
        steps = _sanitize_steps(parsed["steps"], findings=hypothesis.findings_used,
                                profile=profile)
        constrained = []
        original_method = str(failed_step.get("method", "GET")).upper()
        original_payload = {
            key: failed_step[key]
            for key in _PAYLOAD_STEP_KEYS
            if key in failed_step
        }
        rejected_routes = []
        for replacement in steps[:3]:
            # Repairs may adjust routing and assertions. Payload fields stay
            # with the original workflow step and cannot be invented by the
            # repair response.
            candidate = {
                key: value
                for key, value in replacement.items()
                if key in _REPAIR_STEP_KEYS
            }
            candidate_method = str(candidate.get("method", original_method)).upper()
            if candidate_method != original_method:
                continue
            candidate_route = route_path(candidate.get("path"))
            if not route_is_observed(candidate.get("path"), observed_routes):
                rejected_routes.append(candidate_route or "[missing path]")
                continue
            if original_payload and not constrained:
                candidate.update(original_payload)
            constrained.append(candidate)
        steps = constrained
        if not steps:
            rejected = rejected_routes[0] if rejected_routes else "[no observed routes]"
            return None, f"LLM repair path not in recon output: {rejected}"
        if hypothesis.chain_type == "file_upload_to_rce":
            steps = _bind_bounded_upload_payload(
                steps,
                list(hypothesis.steps) + list(remaining_steps),
            )
        steps = _ensure_login_steps_have_email(steps, profile=profile)
        return steps[:3], str(parsed.get("reasoning", "LLM repair proposal"))
    except Exception as exc:
        return None, f"LLM repair unavailable: {exc}"


def _react_decide_next(hypothesis: Hypothesis, completed_step: dict,
                       observation: dict, remaining_steps: list[dict],
                       context: dict, secrets: list[str]) -> dict:
    """Ask the model whether the human-approved sequence should continue.

    The model may continue the reviewed plan or stop it. It cannot add or
    rewrite a request here. Repairs remain handled by the separately bounded
    repair path, and every request still passes the human step gate.
    """
    def route(step):
        parsed = urlsplit(str(step.get("path") or ""))
        return parsed.path or ("[local action]" if step.get("action") else "[route unavailable]")

    summary = {
        "task": "react_after_validation_observation",
        "chain_type": hypothesis.chain_type,
        "completed_step": {
            "action": completed_step.get("action"),
            "method": str(completed_step.get("method", "GET")).upper(),
            "route": route(completed_step),
        },
        "observation": {
            "ok": observation.get("ok"),
            "status_code": observation.get("status_code"),
            "error": observation.get("error"),
            "assertions": [
                {"name": item.get("name"), "passed": item.get("passed"),
                 "strength": item.get("strength")}
                for item in observation.get("assertions", []) if isinstance(item, dict)
            ],
            "confirmation_ok": observation.get("confirmation_ok"),
            "new_reference_count": len(observation.get("discovered_references") or []),
            "extracted_variable_names": sorted(str(key) for key in context),
        },
        "remaining_reviewed_steps": [
            {"index": index + 1,
             "action": step.get("action"),
             "method": str(step.get("method", "GET")).upper(),
             "route": route(step),
             "assertion_names": sorted((step.get("expect") or {}).keys())
                                if isinstance(step.get("expect"), dict) else []}
            for index, step in enumerate(remaining_steps)
        ],
        "decision_rules": [
            "Return JSON with decision and reason fields only.",
            "decision must be continue or stop.",
            "Continue only with the remaining human-reviewed steps shown here.",
            "Stop when the observation contradicts the hypothesis or continuing cannot add useful evidence.",
            "Do not claim the chain is confirmed from an intermediate observation.",
        ],
    }
    try:
        parsed = _extract_json(ask_llm(json.dumps(summary, sort_keys=True), max_tokens=350, retries=1))
        decision = str((parsed or {}).get("decision", "continue")).casefold()
        if decision not in {"continue", "stop"}:
            decision = "continue"
        reason = str((parsed or {}).get("reason", "No reason supplied"))[:240]
        reason = _redact_values(reason, secrets)
        if decision == "continue":
            reason_code = "continue_reviewed_steps"
        else:
            reason_code = "stop_after_observation"
        return {"decision": decision, "reason": reason, "reason_code": reason_code}
    except Exception as exc:
        return {"decision": "continue", "reason": f"Model decision unavailable: {type(exc).__name__}",
                "reason_code": "continue_after_model_unavailable"}


def run_adaptive(hypothesis: Hypothesis, base_url: str, *,
                 timeout: int = 10,
                 initial_headers: dict | None = None,
                 initial_cookies: dict | None = None,
                 verify_ssl: bool | None = None,
                 max_repairs: int = 1,
                 repair_with_llm: bool = False,
                 profile: str = "generic",
                 scope: ScopeContract | None = None,
                 lab_oracle=None,
                 spa_fallback_routes=None,
                 continuation_policy: str = "llm",
                 continuation_with_llm: bool | None = None,
                 approve_step: Callable[[Hypothesis, int, dict], bool] | None = None) -> AdaptiveResult:
    """Execute a hypothesis one step at a time and update live findings."""
    if continuation_policy not in {"llm", "deterministic"}:
        raise ValueError("continuation_policy must be llm or deterministic")
    if continuation_with_llm is None:
        continuation_with_llm = repair_with_llm
    hypothesis.validated = False
    hypothesis.status = "pending"
    hypothesis.validation_reason = ""
    hypothesis.extracted_context = {}
    hypothesis.evidence = []
    hypothesis.oracle_evidence = []
    control_issue = chain_control_issue(
        hypothesis.chain_type, hypothesis.steps, hypothesis.principal_context,
    )
    if control_issue:
        hypothesis.status = "inconclusive"
        hypothesis.validation_reason = control_issue
        hypothesis.evidence = [{"ok": False, "error": "principal_control",
                                "reason": control_issue}]
        return AdaptiveResult(False, {}, hypothesis.evidence, hypothesis.findings_used)
    runtime_secrets = dict(hypothesis.runtime_secrets or {})
    hypothesis.runtime_secrets.clear()
    secret_names = set(runtime_secrets)

    def safe_context(values):
        return {key: value for key, value in values.items() if key not in secret_names}

    live_findings = list(hypothesis.findings_used or [])
    discovered: list[dict] = []
    discovered_keys: set[tuple] = set()
    attempted_urls: set[str] = set()
    context: dict[str, Any] = {
        **principal_summary(hypothesis.principal_context), **runtime_secrets,
    }

    if not hypothesis.steps:
        hypothesis.status = "inconclusive"
        hypothesis.validation_reason = "No executable steps"
        return AdaptiveResult(False, context, [], live_findings)

    scope = scope or ScopeContract.for_target(base_url)
    with scoped_session(scope, "validator") as session:
        if initial_headers:
            session.headers.update(initial_headers)
        if initial_cookies:
            session.cookies.update(initial_cookies)

        index = 0
        llm_repairs = 0
        probe_passed = False
        while index < len(hypothesis.steps):
            step = hypothesis.steps[index]
            is_alternative_container = step.get("action") == "any_of"
            if (approve_step is not None and not is_alternative_container
                    and not approve_step(hypothesis, index, step)):
                hypothesis.status = "inconclusive"
                hypothesis.validation_reason = "Human reviewer stopped before this step; no request was sent"
                hypothesis.extracted_context = safe_context(context)
                hypothesis.findings_used = live_findings
                return AdaptiveResult(False, hypothesis.extracted_context,
                                      hypothesis.evidence, live_findings)
            before = len(hypothesis.evidence)
            ok, context = _run_steps(
                [step], base_url, session, timeout=timeout,
                verify_ssl=verify_ssl, evidence=hypothesis.evidence,
                initial_context=context,
                redact_values=list(runtime_secrets.values()),
                scope=scope,
                spa_fallback_routes=spa_fallback_routes,
                before_step=(
                    (lambda step_number, alternative: approve_step(
                        hypothesis, index + step_number - 1, alternative,
                    )) if approve_step is not None and is_alternative_container else None
                ),
            )
            observations = hypothesis.evidence[before:]
            attempted_urls.update(str(item.get("url")) for item in observations if item.get("url"))
            _record_observations(observations, live_findings, discovered, discovered_keys)
            if not ok and any(item.get("error") == "review" for item in observations):
                hypothesis.status = "inconclusive"
                hypothesis.validation_reason = (
                    "Human reviewer stopped before the next alternative; no further request was sent"
                )
                hypothesis.extracted_context = safe_context(context)
                hypothesis.findings_used = live_findings
                return AdaptiveResult(False, hypothesis.extracted_context,
                                      hypothesis.evidence, live_findings)

            if not ok:
                principal_error = next((item for item in observations
                                        if item.get("error") in {
                                            "principal_control",
                                            "principal_baseline_unknown",
                                            "principal_already_privileged",
                                        } or (
                                            item.get("principal_control") == "privilege_denied"
                                            and type(item.get("status_code")) is int
                                            and 200 <= item["status_code"] < 300
                                        )), None)
                if principal_error:
                    hypothesis.status = "inconclusive"
                    hypothesis.validation_reason = (
                        "Ordinary session already accessed the protected resource; privilege "
                        "escalation was not demonstrated"
                        if principal_error.get("principal_control") == "privilege_denied"
                        and type(principal_error.get("status_code")) is int
                        and 200 <= principal_error["status_code"] < 300
                        else principal_error.get("reason", "Principal baseline was unsuitable")
                    )
                    hypothesis.extracted_context = safe_context(context)
                    hypothesis.principal_context = principal_summary(context)
                    hypothesis.findings_used = live_findings
                    return AdaptiveResult(False, hypothesis.extracted_context,
                                          hypothesis.evidence, live_findings)

            repairs = 0
            while not ok and repairs < max_repairs and observations:
                if step.get("action") in ("upload_variants", "concurrent_burst"):
                    break
                candidate_steps = _discovered_retry_candidates(
                    step, observations[-1], discovered, attempted_urls,
                )
                if not candidate_steps:
                    candidate_steps = _repair_candidates(step, observations[-1])
                if not candidate_steps:
                    break
                # A route/body-format retry is a new request, so it must pass
                # the same human gate as a model-proposed replacement.
                repaired_step = candidate_steps[0]
                if approve_step is not None and not approve_step(
                        hypothesis, index, repaired_step):
                    hypothesis.status = "inconclusive"
                    hypothesis.validation_reason = (
                        "Human reviewer stopped before the repaired step; no request was sent"
                    )
                    hypothesis.extracted_context = safe_context(context)
                    hypothesis.findings_used = live_findings
                    return AdaptiveResult(False, hypothesis.extracted_context,
                                          hypothesis.evidence, live_findings)
                repairs += 1
                repair_before = len(hypothesis.evidence)
                ok, context = _run_steps(
                    [repaired_step], base_url, session, timeout=timeout,
                    verify_ssl=verify_ssl, evidence=hypothesis.evidence,
                    initial_context=context,
                    redact_values=list(runtime_secrets.values()),
                    scope=scope,
                    spa_fallback_routes=spa_fallback_routes,
                )
                observations = hypothesis.evidence[repair_before:]
                attempted_urls.update(str(item.get("url")) for item in observations if item.get("url"))
                _record_observations(observations, live_findings, discovered, discovered_keys)
                if ok:
                    hypothesis.steps[index] = repaired_step

            if not ok:
                principal_error = next((item for item in observations
                                        if item.get("error") in {
                                            "principal_control",
                                            "principal_baseline_unknown",
                                            "principal_already_privileged",
                                        }), None)
                if principal_error:
                    hypothesis.status = "inconclusive"
                    hypothesis.validation_reason = principal_error.get(
                        "reason", "Principal baseline was unsuitable",
                    )
                    hypothesis.extracted_context = safe_context(context)
                    hypothesis.principal_context = principal_summary(context)
                    hypothesis.findings_used = live_findings
                    return AdaptiveResult(False, hypothesis.extracted_context,
                                          hypothesis.evidence, live_findings)
                if lab_oracle is not None and not any(
                        item.get("error") == "spa_fallback" for item in observations):
                    hypothesis.findings_used = live_findings
                    oracle_match = lab_oracle.adjudicate_hypothesis(
                        hypothesis, context, redact_targets=(live_findings, discovered)
                    )
                    live_findings[:] = hypothesis.findings_used
                    if oracle_match:
                        hypothesis.extracted_context = safe_context(context)
                        return AdaptiveResult(True, hypothesis.extracted_context,
                                              hypothesis.evidence, live_findings)
                repair_note = ""
                if (
                    repair_with_llm
                    and hypothesis.chain_type != "python_eval_to_rce"
                    and step.get("action") != "upload_variants"
                    and llm_repairs < max_repairs
                    and observations
                ):
                    replacement, repair_reason = _llm_repair_steps(
                        hypothesis, step, hypothesis.steps[index + 1:],
                        observations[-1], profile,
                    )
                    llm_repairs += 1
                    if replacement:
                        print(f"[adaptive] LLM repair for {hypothesis.chain_type}: {repair_reason[:120]}")
                        if step.get("principal_control_target") and replacement:
                            replacement[0]["principal_control_target"] = True
                        hypothesis.steps[index:] = replacement
                        continue
                    repair_note = repair_reason
                if hypothesis.chain_type == "python_eval_to_rce":
                    # The two arithmetic probes are independent. Keep the
                    # failed response for the audit trail, then run the next
                    # bounded probe instead of aborting or asking the model
                    # to invent a replacement payload.
                    index += 1
                    continue
                transient = any(item.get("error") in ("transport", "dependency", "scope", "rate_limited_burst", "invalid_step")
                                for item in observations)
                hypothesis.status = "inconclusive" if transient else "failed"
                step_reason = observations[-1].get("reason", "Step failed") if observations else "Step failed"
                hypothesis.validation_reason = f"{step_reason}; {repair_note}" if repair_note else step_reason
                hypothesis.extracted_context = safe_context(context)
                hypothesis.findings_used = live_findings
                return AdaptiveResult(False, safe_context(context), hypothesis.evidence, live_findings)

            probe_passed = True
            if ((continuation_with_llm or continuation_policy == "deterministic") and index + 1 < len(hypothesis.steps)
                    and len(hypothesis.react_trace) < _MAX_REACT_DECISIONS):
                if continuation_policy == "deterministic":
                    # Continue only when at least one assertion ran and all passed; ambiguity stops.
                    assertions = [a for event in observations for a in event.get("assertions", [])
                                  if isinstance(a, dict)]
                    passed = bool(assertions) and all(a.get("passed") is True for a in assertions)
                    react = {"decision": "continue" if passed else "stop",
                             "reason_code": "assertions_passed" if passed else "ambiguous_or_failed_assertions",
                             "reason": "All recorded assertions passed." if passed else "No assertions or an assertion did not pass."}
                else:
                    react = _react_decide_next(
                        hypothesis, step, observations[-1] if observations else {},
                        hypothesis.steps[index + 1:], context,
                        [str(value) for value in runtime_secrets.values()],
                    )
                hypothesis.react_trace.append({
                    "after_step": index + 1,
                    "source": hypothesis.source,
                    "policy": continuation_policy,
                    "decision": react["decision"],
                    "reason_code": react["reason_code"],
                    "reason": react["reason"],
                })
                if react["decision"] == "stop":
                    hypothesis.status = "observed"
                    hypothesis.validation_reason = (
                        f"ReAct stopped after step {index + 1}: {react['reason']}"
                    )
                    hypothesis.extracted_context = safe_context(context)
                    hypothesis.findings_used = live_findings
                    return AdaptiveResult(False, hypothesis.extracted_context,
                                          hypothesis.evidence, live_findings)
            index += 1

    hypothesis.extracted_context = safe_context(context)
    hypothesis.principal_context = principal_summary(context)
    hypothesis.findings_used = live_findings
    if lab_oracle is not None:
        matched = lab_oracle.adjudicate_hypothesis(
            hypothesis, context, redact_targets=(live_findings, discovered)
        )
        live_findings[:] = hypothesis.findings_used
        hypothesis.extracted_context = safe_context(context)
        return AdaptiveResult(matched, hypothesis.extracted_context,
                              hypothesis.evidence, live_findings)
    final_evidence = next(
        (item for item in reversed(hypothesis.evidence) if "confirmation_ok" in item),
        None,
    )
    final_step = hypothesis.steps[-1]
    final_action = final_step.get("action")
    allowed_final = (
        final_action is None
        or (final_action == "concurrent_burst"
            and hypothesis.chain_type == "race_condition_to_privilege")
        or final_action == "upload_variants"
    )
    has_final_check = (
        final_action == "upload_variants"
        or _has_confirmation_evidence(final_step.get("confirm"))
    )
    if final_evidence and final_evidence.get("confirmation_ok") and allowed_final and has_final_check:
        hypothesis.validated = True
        hypothesis.status = "confirmed"
        hypothesis.validation_reason = (
            "Upload variant returned the expected canary marker"
            if hypothesis.steps[-1].get("action") == "upload_variants"
            else "Explicit final-effect assertions passed"
        )
        return AdaptiveResult(True, safe_context(context), hypothesis.evidence, live_findings)
    if hypothesis.chain_type in PROBE_ONLY:
        if hypothesis.chain_type == "python_eval_to_rce" and not probe_passed:
            hypothesis.status = "failed"
            hypothesis.validation_reason = "No bounded arithmetic probe passed; evaluation remains unobserved"
            return AdaptiveResult(False, safe_context(context), hypothesis.evidence, live_findings)
        hypothesis.status = "observed"
        hypothesis.validation_reason = PROBE_ONLY[hypothesis.chain_type]
        return AdaptiveResult(False, safe_context(context), hypothesis.evidence, live_findings)

    if not allowed_final or not has_final_check:
        hypothesis.status = "observed"
        hypothesis.validation_reason = "Steps completed without explicit final-effect confirmation"
        return AdaptiveResult(False, context, hypothesis.evidence, live_findings)

    final_evidence = next(
        (item for item in reversed(hypothesis.evidence) if "confirmation_ok" in item),
        None,
    )
    if not final_evidence or not final_evidence.get("confirmation_ok"):
        hypothesis.status = "suspected"
        hypothesis.validation_reason = "Final-effect confirmation assertion failed"
        return AdaptiveResult(False, context, hypothesis.evidence, live_findings)

    hypothesis.validated = True
    hypothesis.status = "confirmed"
    hypothesis.validation_reason = "Explicit final-effect assertions passed"
    return AdaptiveResult(True, safe_context(context), hypothesis.evidence, live_findings)


def validate_all_adaptive(hypotheses: list[Hypothesis], base_url: str, **kwargs) -> list[Hypothesis]:
    """Validate primary and fallback plans with the adaptive executor."""
    confirmed = []
    for hypothesis in hypotheses:
        scope = kwargs.get("scope")
        if scope is not None and scope.kill_switch_active:
            hypothesis.runtime_secrets.clear()
            hypothesis.validated = False
            hypothesis.status = "inconclusive"
            hypothesis.validation_reason = "Scope kill switch is active; validation was skipped"
            hypothesis.evidence.append({"ok": False, "error": "scope",
                                        "reason": "Scope kill switch is active; no request was sent"})
            continue
        print(f"\n[adaptive] Testing chain: {hypothesis.chain_type}")
        runtime_secrets = dict(hypothesis.runtime_secrets or {})
        result = run_adaptive(hypothesis, base_url, **kwargs)
        if result.success:
            confirmed.append(hypothesis)
            continue

        decisions = (hypothesis.human_review or {}).get("steps", [])
        if decisions and decisions[-1].get("action") in {"stop", "defer", "blocked_scope"}:
            # A reviewer stop applies to the chain. Do not start its fallback
            # workflow after the person declined the next request.
            continue
        if hypothesis.react_trace and hypothesis.react_trace[-1].get("decision") == "stop":
            # Respect the model's bounded stop decision as well. A fallback
            # would otherwise start a new workflow after the ReAct loop ended.
            continue

        if scope is not None and scope.kill_switch_active:
            hypothesis.status = "inconclusive"
            hypothesis.validation_reason = "Scope kill switch is active; fallback validation was skipped"
            continue

        if hypothesis.fallback_steps and hypothesis.steps != hypothesis.fallback_steps:
            backup = Hypothesis(
                chain_type=hypothesis.chain_type,
                findings_used=hypothesis.findings_used,
                reasoning=hypothesis.reasoning,
                steps=hypothesis.fallback_steps,
                confidence=hypothesis.confidence,
                source=f"{hypothesis.source}+fallback",
                runtime_secrets=dict(runtime_secrets),
                principal_context=dict(hypothesis.principal_context),
                human_review={**hypothesis.human_review,
                              "steps": list(hypothesis.human_review.get("steps", []))},
            )
            backup_result = run_adaptive(backup, base_url, **kwargs)
            if backup_result.success:
                hypothesis.steps = backup.steps
                hypothesis.source = backup.source
                hypothesis.validated = True
                hypothesis.status = backup.status
                hypothesis.validation_reason = backup.validation_reason
                hypothesis.extracted_context = backup.extracted_context
                hypothesis.principal_context = backup.principal_context
                hypothesis.evidence.extend(backup.evidence)
                hypothesis.findings_used = backup.findings_used
                hypothesis.oracle_evidence = backup.oracle_evidence
                hypothesis.human_review = backup.human_review
                hypothesis.react_trace.extend(backup.react_trace)
                confirmed.append(hypothesis)
            else:
                hypothesis.evidence.extend(backup.evidence)
                hypothesis.oracle_evidence.extend(backup.oracle_evidence)
                hypothesis.human_review = backup.human_review
                hypothesis.react_trace.extend(backup.react_trace)
                if backup.status in ("observed", "suspected"):
                    hypothesis.status = backup.status
                    hypothesis.validation_reason = backup.validation_reason
    return confirmed
