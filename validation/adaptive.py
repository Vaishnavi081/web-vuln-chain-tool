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
from typing import Any

import requests
from config.scope import ScopeContract, scoped_session

from reasoning.hypothesis import Hypothesis
from validation.validator import (
    _has_confirmation_evidence,
    _run_steps,
)
from validation.discovery import contains_flag_pattern, extract_response_references
from reasoning.llm_client import ask_llm
from reasoning.react_loop import (
    _extract_json,
    _sanitize_steps,
    _ensure_login_steps_have_email,
    _bind_bounded_upload_payload,
)


PROBE_ONLY = {
    "python_eval_to_rce": "Bounded arithmetic evaluation observed; OS command execution remains unverified",
    "ssti_to_rce": "Template probe matched; command execution remains unverified",
    "insecure_deserialization_to_rce": "Deserialization probe completed; command execution remains unverified",
    "race_condition_to_privilege": "Sequential baseline completed; concurrent state change remains unverified",
}

_DISCOVERY_LIMIT = 20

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
    prompt = {
        "task": "repair_one_authorized_http_workflow",
        "chain_type": hypothesis.chain_type,
        "failed_step": failed_step,
        "remaining_steps": remaining_steps,
        "observation": observation,
        "findings": hypothesis.findings_used[-40:],
        "rules": [
            "Return JSON only with keys reasoning and steps.",
            "Return at most three replacement steps.",
            "Use paths from findings or the existing workflow only.",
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
        for index, replacement in enumerate(steps[:3]):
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
            if original_payload and index == 0:
                candidate.update(original_payload)
            constrained.append(candidate)
        steps = constrained
        if hypothesis.chain_type == "file_upload_to_rce":
            steps = _bind_bounded_upload_payload(
                steps,
                list(hypothesis.steps) + list(remaining_steps),
            )
        steps = _ensure_login_steps_have_email(steps, profile=profile)
        return steps[:3], str(parsed.get("reasoning", "LLM repair proposal"))
    except Exception as exc:
        return None, f"LLM repair unavailable: {exc}"


def run_adaptive(hypothesis: Hypothesis, base_url: str, *,
                 timeout: int = 10,
                 initial_headers: dict | None = None,
                 initial_cookies: dict | None = None,
                 verify_ssl: bool | None = None,
                 max_repairs: int = 1,
                 repair_with_llm: bool = False,
                 profile: str = "generic",
                 scope: ScopeContract | None = None,
                 lab_oracle=None) -> AdaptiveResult:
    """Execute a hypothesis one step at a time and update live findings."""
    hypothesis.validated = False
    hypothesis.status = "pending"
    hypothesis.validation_reason = ""
    hypothesis.extracted_context = {}
    hypothesis.evidence = []
    hypothesis.oracle_evidence = []
    runtime_secrets = dict(hypothesis.runtime_secrets or {})
    hypothesis.runtime_secrets.clear()
    secret_names = set(runtime_secrets)

    def safe_context(values):
        return {key: value for key, value in values.items() if key not in secret_names}

    live_findings = list(hypothesis.findings_used or [])
    discovered: list[dict] = []
    discovered_keys: set[tuple] = set()
    attempted_urls: set[str] = set()
    context: dict[str, Any] = dict(runtime_secrets)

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
            before = len(hypothesis.evidence)
            ok, context = _run_steps(
                [step], base_url, session, timeout=timeout,
                verify_ssl=verify_ssl, evidence=hypothesis.evidence,
                initial_context=context,
                redact_values=list(runtime_secrets.values()),
            )
            observations = hypothesis.evidence[before:]
            attempted_urls.update(str(item.get("url")) for item in observations if item.get("url"))
            _record_observations(observations, live_findings, discovered, discovered_keys)

            repairs = 0
            while not ok and repairs < max_repairs and observations:
                if step.get("action") == "upload_variants":
                    break
                candidate_steps = _discovered_retry_candidates(
                    step, observations[-1], discovered, attempted_urls,
                )
                if not candidate_steps:
                    candidate_steps = _repair_candidates(step, observations[-1])
                if not candidate_steps:
                    break
                repairs += 1
                repair_before = len(hypothesis.evidence)
                ok, context = _run_steps(
                    [candidate_steps[0]], base_url, session, timeout=timeout,
                    verify_ssl=verify_ssl, evidence=hypothesis.evidence,
                    initial_context=context,
                    redact_values=list(runtime_secrets.values()),
                )
                observations = hypothesis.evidence[repair_before:]
                attempted_urls.update(str(item.get("url")) for item in observations if item.get("url"))
                _record_observations(observations, live_findings, discovered, discovered_keys)
                if ok:
                    hypothesis.steps[index] = candidate_steps[0]

            if not ok:
                if lab_oracle is not None:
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
                transient = any(item.get("error") in ("transport", "dependency", "scope")
                                for item in observations)
                hypothesis.status = "inconclusive" if transient else "failed"
                step_reason = observations[-1].get("reason", "Step failed") if observations else "Step failed"
                hypothesis.validation_reason = f"{step_reason}; {repair_note}" if repair_note else step_reason
                hypothesis.extracted_context = safe_context(context)
                hypothesis.findings_used = live_findings
                return AdaptiveResult(False, safe_context(context), hypothesis.evidence, live_findings)

            probe_passed = True
            index += 1

    hypothesis.extracted_context = safe_context(context)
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
    if final_evidence and final_evidence.get("confirmation_ok"):
        hypothesis.validated = True
        hypothesis.status = "confirmed"
        hypothesis.validation_reason = "Upload variant returned the expected canary marker"
        return AdaptiveResult(True, safe_context(context), hypothesis.evidence, live_findings)
    if hypothesis.chain_type in PROBE_ONLY:
        if hypothesis.chain_type == "python_eval_to_rce" and not probe_passed:
            hypothesis.status = "failed"
            hypothesis.validation_reason = "No bounded arithmetic probe passed; evaluation remains unobserved"
            return AdaptiveResult(False, safe_context(context), hypothesis.evidence, live_findings)
        hypothesis.status = "observed"
        hypothesis.validation_reason = PROBE_ONLY[hypothesis.chain_type]
        return AdaptiveResult(False, safe_context(context), hypothesis.evidence, live_findings)

    final_step = hypothesis.steps[-1]
    if final_step.get("action") or not _has_confirmation_evidence(final_step.get("confirm")):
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
            )
            backup_result = run_adaptive(backup, base_url, **kwargs)
            if backup_result.success:
                hypothesis.steps = backup.steps
                hypothesis.source = backup.source
                hypothesis.validated = True
                hypothesis.status = backup.status
                hypothesis.validation_reason = backup.validation_reason
                hypothesis.extracted_context = backup.extracted_context
                hypothesis.evidence.extend(backup.evidence)
                hypothesis.findings_used = backup.findings_used
                hypothesis.oracle_evidence = backup.oracle_evidence
                confirmed.append(hypothesis)
            else:
                hypothesis.evidence.extend(backup.evidence)
                hypothesis.oracle_evidence.extend(backup.oracle_evidence)
                if backup.status in ("observed", "suspected"):
                    hypothesis.status = backup.status
                    hypothesis.validation_reason = backup.validation_reason
    return confirmed
