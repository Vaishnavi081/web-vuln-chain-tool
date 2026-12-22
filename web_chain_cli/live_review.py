"""Interactive human review for live chain hypotheses and validation steps."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urljoin, urlsplit

from config.scope import ScopeViolation
from config.settings import LIMITED_AUTOMATED_CHAIN_TYPES


_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
_MAX_STEPS = 12


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_step(step: object, target: str, scope=None) -> dict:
    """Validate a reviewer-edited step before the scoped executor sees it."""
    if not isinstance(step, dict):
        raise ValueError("each step must be a JSON object")
    result = dict(step)
    action = result.get("action")
    if action == "forge_jwt":
        if result.get("strategy", "none") not in {"none", "hs256_secret", "rs256_key"}:
            raise ValueError("unsupported local JWT strategy")
        return result
    if action == "any_of":
        alternatives = result.get("alternatives")
        if not isinstance(alternatives, list) or not alternatives or len(alternatives) > 8:
            raise ValueError("any_of needs between 1 and 8 read-only alternatives")
        result["alternatives"] = [_safe_step(item, target, scope) for item in alternatives]
        if any(item.get("action") or item.get("method") not in {"GET", "HEAD"}
               for item in result["alternatives"]):
            raise ValueError("any_of alternatives must be plain GET or HEAD requests")
        return result
    if action == "upload_variants":
        path = result.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("upload_variants needs a nonempty path")
        _check_step_url(path, target, scope)
        variants = result.get("variants")
        if not isinstance(variants, list) or not variants or len(variants) > 8:
            raise ValueError("upload_variants needs between 1 and 8 bounded variants")
        return result
    if action == "concurrent_burst":
        count = result.get("concurrency", 5)
        threshold = result.get("min_success", 2)
        if type(count) is not int or not 2 <= count <= 10:
            raise ValueError("concurrent_burst concurrency must be an integer from 2 to 10")
        if type(threshold) is not int or not 1 <= threshold <= count:
            raise ValueError("concurrent_burst min_success must be an integer from 1 to concurrency")
        plain_step = {key: value for key, value in result.items() if key != "action"}
        plain_step.setdefault("method", "POST")
        checked = _safe_step(plain_step, target, scope)
        if checked["method"] not in {"POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("concurrent_burst needs a state-changing HTTP method")
        checked["action"] = action
        for field in ("concurrency", "min_success"):
            if field in result:
                checked[field] = result[field]
        if "confirm" in result and not isinstance(result["confirm"], dict):
            raise ValueError("confirm must be a JSON object")
        return checked
    if action is not None:
        raise ValueError(f"unsupported local action: {action}")

    method = str(result.get("method", "GET")).upper()
    if method not in _METHODS:
        raise ValueError(f"unsupported HTTP method: {method}")
    result["method"] = method
    path = result.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("each step needs a nonempty path")
    parsed_path = urlsplit(path)
    parsed_target = urlsplit(target)
    if parsed_path.scheme or parsed_path.netloc:
        if (parsed_path.scheme.lower(), parsed_path.netloc.lower()) != (
                parsed_target.scheme.lower(), parsed_target.netloc.lower()):
            raise ValueError("edited absolute URLs must stay on the scanned target origin")
        if parsed_path.username is not None or parsed_path.password is not None:
            raise ValueError("credentials are not allowed in an edited URL")
    elif not path.startswith("/") or path.startswith("//"):
        raise ValueError("relative step paths must begin with one slash")
    _check_step_url(path, target, scope)
    for field in ("headers", "params", "expect", "extract"):
        if field in result and result[field] is not None and not isinstance(result[field], dict):
            raise ValueError(f"{field} must be a JSON object")
    return result


def _check_step_url(path: str, target: str, scope=None) -> None:
    """Enforce the active scope for plain and compound HTTP steps."""
    if scope is None:
        return
    try:
        scope.check_url(urljoin(target, path))
    except (ValueError, ScopeViolation) as exc:
        raise ValueError(f"step violates the active scope: {exc}") from None


def _parse_steps(raw: str, target: str, scope=None) -> list[dict]:
    try:
        steps = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from None
    if not isinstance(steps, list) or not steps:
        raise ValueError("enter a nonempty JSON array of steps")
    if len(steps) > _MAX_STEPS:
        raise ValueError(f"a reviewed plan can contain at most {_MAX_STEPS} steps")
    return [_safe_step(step, target, scope) for step in steps]


def _step_description(step: dict, index: int) -> str:
    action = step.get("action")
    if action == "forge_jwt":
        return f"{index}. local JWT candidate creation (no HTTP request)"
    if action == "any_of":
        count = len(step.get("alternatives") or [])
        return f"{index}. try up to {count} read-only alternatives; each request is reviewed separately"
    if action == "upload_variants":
        variants = step.get("variants") or []
        path = str(step.get("path", "/upload"))
        names = [str(item.get("filename", "canary.bin")) for item in variants
                 if isinstance(item, dict)]
        return (f"{index}. bounded upload check: POST {path} ({len(variants)} canary variants: "
                f"{', '.join(names[:8])})")
    if action == "concurrent_burst":
        path = str(step.get("path", "[path unavailable]"))
        parsed = urlsplit(path)
        if parsed.query:
            path = (parsed.path or "/") + "?[query values redacted]"
        threshold = step.get("min_success", 2)
        effect_threshold = max(2, threshold) if type(threshold) is int else "[invalid]"
        return (f"{index}. concurrent burst: {step.get('concurrency', 5)} "
                f"{str(step.get('method', 'POST')).upper()} requests to {path}; "
                f"response threshold {threshold}, "
                f"final-effect threshold {effect_threshold}")
    method = str(step.get("method", "GET")).upper()
    path = str(step.get("path", "[path unavailable]"))
    # Do not display query values copied from scanner output.
    parsed = urlsplit(path)
    if parsed.query:
        path = (parsed.path or "/") + "?[query values redacted]"
    return f"{index}. {method} {path}"


def _friendly_chain_name(value: str) -> str:
    words = str(value or "candidate chain").replace("_to_", " → ").replace("_", " ")
    replacements = {
        "sqli": "SQL injection", "nosql": "NoSQL",
        "idor": "object-level access control (IDOR)",
        "bola": "object-level authorization (BOLA)",
        "ssrf": "server-side request forgery (SSRF)",
        "ssti": "server-side template injection (SSTI)", "rce": "server-side code execution",
        "authn": "authentication", "authz": "authorization", "jwt": "JWT",
        "csrf": "cross-site request forgery (CSRF)",
        "cors": "cross-origin resource sharing (CORS)", "graphql": "GraphQL",
    }
    for short, expanded in replacements.items():
        words = re.sub(rf"\b{short}\b", expanded, words, flags=re.IGNORECASE)
    return words


_PLAIN_CLAIMS = {
    "sqli_auth_bypass_to_idor": (
        "A crafted login input might create a session; the plan then checks whether that session can access another user's object."
    ),
    "nosql_injection_login": (
        "A crafted login input might change how the server checks credentials and create a session without the intended password."
    ),
    "credential_login": (
        "A credential-like value observed by the scan might be accepted at the login boundary."
    ),
    "idor_to_account_takeover": (
        "Changing an object or account identifier might expose or change another user's data. The plan must show that the returned data belongs to a different test user."
    ),
    "mass_assignment_to_admin": (
        "The server might accept an account field that a user should not control, such as a privilege field."
    ),
    "jwt_forgery_to_admin": (
        "The server might accept a modified or forged session token and grant access beyond the signed-in user's role."
    ),
    "ssrf_to_internal_metadata": (
        "A server-side URL input might make the application fetch a resource, and the response might reveal data from that fetch."
    ),
    "path_traversal_to_secret_leak": (
        "A file path input might let a request read a file outside the intended directory."
    ),
    "file_upload_to_rce": (
        "The upload path might accept a file and expose it in a way that affects server behavior. Upload acceptance alone does not show code execution."
    ),
    "open_redirect_to_auth_theft": (
        "A redirect parameter might send a user to an untrusted destination; this plan would need separate evidence of a security impact."
    ),
    "ssti_to_rce": (
        "User-controlled input might be interpreted as server-side template instructions rather than plain text."
    ),
    "python_eval_to_rce": (
        "User-controlled input might be interpreted as server-side code rather than plain data."
    ),
}

_PLAIN_CLASSES = {
    "exposure": "potentially sensitive data",
    "authn": "authentication (sign-in)",
    "authz": "authorization (what a signed-in user may access)",
    "session": "sessions or tokens",
    "injection": "input handling",
    "data_flow": "data movement",
    "client_policy": "browser security policy",
    "availability": "availability",
    "configuration": "site configuration",
}


def _safe_display_text(value: object, limit: int = 260) -> str:
    """Keep review text compact and avoid echoing common secret assignments."""
    text = " ".join(str(value or "").split())
    text = re.sub(
        r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|cookie)\b"
        r"([\s\"']*[:=][\s\"']*)[^\s,;\"'}]+",
        r"\1\2[redacted]", text,
    )
    return text[:limit] + ("…" if len(text) > limit else "")


def _display_route(value: object) -> str:
    """Show an observed route without query values that may contain secrets."""
    raw = str(value or "").strip()
    if not raw:
        return "route not recorded"
    parsed = urlsplit(raw)
    if parsed.scheme or parsed.netloc:
        route = parsed.path or "/"
        if parsed.query:
            route += "?[query values hidden]"
        return route[:180]
    if "?" in raw:
        return raw.split("?", 1)[0][:180] + "?[query values hidden]"
    return _safe_display_text(raw, 180)


def _finding_review_line(item: dict) -> str:
    finding_id = str(item.get("finding_id") or item.get("id") or "unknown")
    class_key = str(item.get("primary_class") or "observation")
    primary_class = _PLAIN_CLASSES.get(class_key, class_key.replace("_", " "))
    finding_type = _friendly_chain_name(_safe_display_text(item.get("type") or "unspecified", 72))
    route = _display_route(item.get("value") or item.get("url"))
    detail = _safe_display_text(item.get("detail"), 180)
    line = f"{finding_id}: {primary_class} / {finding_type} at {route}"
    if detail:
        line += f" — {detail}"
    return line


def _redact_mapping(value: object) -> object:
    """Redact values under credential-like keys while retaining test payloads."""
    sensitive = re.compile(r"password|passwd|token|secret|api[_-]?key|authorization|cookie", re.I)
    if isinstance(value, dict):
        return {str(key): "[redacted]" if sensitive.search(str(key)) else _redact_mapping(item)
                for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_mapping(item) for item in value]
    if isinstance(value, str):
        return _safe_display_text(value, 180)
    return value


def _guided_request_details(step: dict) -> list[str]:
    """Return bounded request context that helps a reviewer understand a step."""
    lines = []
    params = step.get("params")
    if isinstance(params, dict) and params:
        lines.append("Query values: " + json.dumps(_redact_mapping(params), sort_keys=True)[:320])
    body = step.get("json", step.get("data", step.get("body")))
    if body is not None:
        lines.append("Request body: " + json.dumps(_redact_mapping(body), sort_keys=True)[:420])
    headers = step.get("headers")
    if isinstance(headers, dict) and headers:
        lines.append("Request headers (names only): " + ", ".join(sorted(str(key) for key in headers)[:12]))
    return lines


def _guided_assertion_help(expected: object) -> str:
    if isinstance(expected, list):
        names = {str(item.get("name")) for item in expected if isinstance(item, dict)}
        if names and names <= {"status", "status_in", "expect_status"}:
            return "This checks only the HTTP response code. A response code alone does not show that a security weakness exists."
        if expected:
            return "This checks response conditions listed below. A passing check is evidence for this step, not proof of the whole claim by itself."
        return "No explicit success check is configured for this step."
    if not isinstance(expected, dict) or not expected:
        return "No explicit success check is configured for this step."
    keys = set(expected)
    if keys == {"json_array_contains"}:
        spec = expected.get("json_array_contains")
        match = spec.get("match") if isinstance(spec, dict) else None
        if isinstance(match, dict) and match:
            fields = ", ".join(sorted(str(key) for key in match))
            return ("This checks whether one response-array item matches all listed fields "
                    f"({fields}); a different older item cannot satisfy only part of the match.")
        return "This array check is incomplete because it has no item fields to match."
    if keys <= {"status", "status_in", "expect_status"}:
        return "This checks only the HTTP response code. A response code alone does not show that a security weakness exists."
    return "This compares the response with the listed conditions. A passing step is still only one piece of evidence for the full claim."


def _guided_claim(hypothesis) -> str:
    claim = _PLAIN_CLAIMS.get(str(hypothesis.chain_type))
    if claim:
        return claim
    return ("No plain-language summary is available for this proposal type. "
            "The technical explanation and the exact proposed checks are shown below; defer if you cannot assess them.")


def _guided_final_check(hypothesis) -> tuple[str, str]:
    """Explain the actual final check without upgrading a status-only response."""
    for step in reversed(hypothesis.steps or []):
        if not isinstance(step, dict):
            continue
        check = step.get("confirm") or step.get("confirmation_assertions")
        if check:
            rendered = json.dumps(check, sort_keys=True)[:280]
            return rendered, _guided_assertion_help(check)
    if hypothesis.steps:
        last_step = hypothesis.steps[-1]
        if isinstance(last_step, dict) and last_step.get("expect"):
            check = last_step["expect"]
            rendered = json.dumps(check, sort_keys=True)[:280]
            return rendered, (
                "This is the last step's response check, not necessarily a check of the claimed security impact. "
                + _guided_assertion_help(check)
            )
    return "No explicit final-effect check is configured.", "This plan cannot establish the complete claim without one."


def _guided_outcome(status: str, reason: str) -> str:
    explanations = {
        "confirmed": "The pipeline's final check passed. Review the recorded evidence before treating the whole claim as established.",
        "observed": "Some steps completed, but the pipeline did not collect enough final evidence to confirm the claim.",
        "failed": "A required step or assertion did not pass. This run did not support the complete claim.",
        "inconclusive": "The run could not decide. Required evidence or state was unavailable.",
        "suspected": "The final effect check did not pass, so the claim remains unconfirmed.",
    }
    return explanations.get(status, f"The pipeline recorded '{status}'. {reason}")


def _decision(input_fn, prompt: str, choices: dict[str, str], *, default=None,
              help_text: str | None = None) -> str:
    aliases = {key: value for key, value in choices.items()}
    aliases.update({value: value for value in choices.values()})
    while True:
        try:
            answer = input_fn(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            if "stop" in choices.values():
                return "stop"
            if "defer" in choices.values():
                return "defer"
            if "deferred" in choices.values():
                return "deferred"
            if "other" in choices.values():
                return "other"
            return next(iter(choices.values()))
        if not answer and default is not None:
            return default
        if answer in {"?", "h", "help"} and help_text:
            print("  " + help_text)
            continue
        if answer in aliases:
            return aliases[answer]
        print("Choose one of the displayed letters.")


def review_hypotheses(hypotheses: list, target: str, events: list[dict], *,
                      scope=None, input_fn=None, audience="guided",
                      automated=False) -> list:
    """Apply the explicit human gate or automated scope preflight to plans."""
    input_fn = input if input_fn is None else input_fn
    approved = []
    interactive = bool(getattr(sys.stdin, "isatty", lambda: False)()) or input_fn is not input
    for index, hypothesis in enumerate(hypotheses, 1):
        hypothesis_number = sum(
            item.get("kind") == "hypothesis" for item in events
            if isinstance(item, dict)
        ) + 1
        hypothesis_id = f"H-{hypothesis_number:03d}"
        review = {"status": "deferred", "action": "defer", "reason_code": "review_requires_terminal",
                  "reviewed_at": _now(), "steps": [], "hypothesis_id": hypothesis_id}
        candidate_id = getattr(hypothesis, "candidate_id", None)
        if candidate_id:
            review.update({
                "candidate_id": candidate_id,
                "review_tier": getattr(hypothesis, "candidate_review_tier", None),
                "review_tier_policy_version": getattr(
                    hypothesis, "candidate_review_tier_policy_version", None,
                ),
            })
        if automated:
            reason = None
            checked_steps = []
            try:
                if scope is None:
                    raise ValueError("active scope unavailable")
                scope.check_active()
                scope.check_url(target)
                if hypothesis.chain_type not in LIMITED_AUTOMATED_CHAIN_TYPES:
                    raise ValueError("chain family is outside the unattended allowlist")
                if candidate_id:
                    raise ValueError("search candidate is below the automatic Tier A gate")
                if not isinstance(hypothesis.steps, list) or not hypothesis.steps:
                    raise ValueError("candidate has no executable steps")
                if len(hypothesis.steps) > _MAX_STEPS:
                    raise ValueError(f"candidate exceeds the {_MAX_STEPS}-step limit")
                checked_steps = [_safe_step(step, target, scope) for step in hypothesis.steps]
            except (ValueError, TypeError, AttributeError, ScopeViolation) as exc:
                reason = str(exc)[:200]

            status = "held_automated" if reason else "approved_automated"
            action = "hold" if reason else "auto_approve"
            reason_code = "automated_preflight_failed" if reason else "in_scope_bounded_plan"
            review.update({
                "status": status, "action": action, "reason_code": reason_code,
                "approval_mode": "automated_scope_preflight", "reviewed_at": _now(),
            })
            hypothesis.human_review = review
            if reason:
                hypothesis.status = "inconclusive"
                hypothesis.validation_reason = "Automatic validation held the plan: " + reason
                hypothesis.runtime_secrets.clear()
                print(f"[automated validation] Holding {hypothesis.chain_type}: {reason}")
            else:
                hypothesis.steps = checked_steps
                approved.append(hypothesis)
                print(f"[automated validation] Plan passed scope preflight: {hypothesis.chain_type}")
            events.append({
                "kind": "hypothesis", "hypothesis_id": hypothesis_id,
                "hypothesis_index": index, "chain_type": hypothesis.chain_type,
                "action": action, "reason_code": reason_code,
                "timestamp": review["reviewed_at"],
                **({"candidate_id": candidate_id} if candidate_id else {}),
            })
            continue
        if not interactive:
            hypothesis.human_review = review
            print(f"[human review] {hypothesis.chain_type}: deferred because no interactive terminal is available")
            events.append({"kind": "hypothesis", "hypothesis_id": hypothesis_id,
                           "hypothesis_index": index,
                           "chain_type": hypothesis.chain_type, "action": "defer",
                           "reason_code": "review_requires_terminal", "timestamp": review["reviewed_at"]})
            continue

        title = _friendly_chain_name(hypothesis.chain_type) if audience == "guided" else hypothesis.chain_type
        print(f"\n[human review] Hypothesis {index}/{len(hypotheses)}: {title}")
        if audience == "guided":
            print("  WHAT THE TOOL IS CLAIMING")
            print("    " + _guided_claim(hypothesis))
            candidate_id = getattr(hypothesis, "candidate_id", None)
            if candidate_id:
                print(f"  SEARCH-GENERATED CANDIDATE {candidate_id}")
                missing = getattr(hypothesis, "candidate_missing_evidence", [])
                for item in missing:
                    print("    Missing evidence: " + _safe_display_text(item, 240))
                has_fixed_registration = any(
                    isinstance(step, dict) and isinstance(step.get("body"), dict)
                    and any(isinstance(step["body"].get(key), str) and step["body"].get(key)
                            for key in ("email", "password", "repeatPassword"))
                    for step in hypothesis.steps
                ) and not getattr(hypothesis, "candidate_credentials_generated", False)
                needs_fresh = any("fresh" in str(item).casefold() and any(
                    word in str(item).casefold() for word in ("credential", "email", "password"))
                    for item in missing)
                if has_fixed_registration or needs_fresh:
                    print("    WARNING: edit this recipe to use fresh credentials before approval.")
                elif getattr(hypothesis, "candidate_credentials_generated", False):
                    print("    Runner generated fresh disposable account credentials for this run; passwords stay hidden.")
            print("  WHAT THE TOOL OBSERVED")
            print("    Technical rationale: " + _safe_display_text(hypothesis.reasoning, 420))
            print(f"  Model confidence score: {hypothesis.confidence:.2f}. This is a ranking signal, not a probability that the issue is real.")
        else:
            print(f"  Confidence {hypothesis.confidence:.2f} from {hypothesis.source}")
            print(f"  Reasoning: {' '.join(str(hypothesis.reasoning or '').split())[:500]}")
        if audience == "guided":
            finding_records = [item for item in (hypothesis.findings_used or []) if isinstance(item, dict)]
            print("  Scan observations used (these can be incomplete or noisy):")
            if finding_records:
                for item in finding_records[:8]:
                    print("    • " + _finding_review_line(item))
                if len(finding_records) > 8:
                    print(f"    • plus {len(finding_records) - 8} more observation(s)")
            else:
                print("    • none recorded")
            final_check, final_meaning = _guided_final_check(hypothesis)
            print("  EVIDENCE NEEDED FOR THE CLAIM")
            print("    Final check: " + final_check)
            print("    Meaning: " + final_meaning)
            print("    Evidence against or not supporting it: a required step fails or the final-effect check fails.")
            print("    A failed probe does not prove the target has no vulnerability; it only means this plan did not demonstrate it.")
        else:
            finding_ids = [str(item.get("finding_id") or item.get("id") or "unknown")
                           for item in hypothesis.findings_used if isinstance(item, dict)]
            print("  Supporting finding IDs: " + (", ".join(finding_ids[:20]) or "none recorded"))
        print("  Proposed steps:")
        for step_index, step in enumerate(hypothesis.steps, 1):
            print("   " + _step_description(step, step_index))
            if audience == "guided" and isinstance(step, dict):
                note = _safe_display_text(step.get("note"), 200)
                if note:
                    print("      Purpose suggested by the tool: " + note)
                expected = step.get("expect")
                if expected:
                    print("      Success check: " + json.dumps(expected, sort_keys=True)[:280])
                    print("      Meaning: " + _guided_assertion_help(expected))
                confirmation = step.get("confirm") or step.get("confirmation_assertions")
                if confirmation:
                    print("      Final-effect check for the claim: " + json.dumps(confirmation, sort_keys=True)[:280])
                    print("      Meaning: " + _guided_assertion_help(confirmation))
                for detail in _guided_request_details(step):
                    print("      " + detail)
        if audience == "guided":
            print("  CHOOSE WHAT TO DO")
            print("    [a] Continue to request review — sends nothing now; each request is reviewed separately.")
            print("    [e] Edit plan — replace the steps with JSON (advanced option).")
            print("    [r] Reject — skip this chain for this run; the scan observations remain in the report. No requests.")
            print("    [d] Defer — skip it for now and keep it for later review. Safe default if unsure. No requests.")
            print("    [?] Help — repeat what each choice does. Pressing Enter also defers.")
            print("  You are deciding whether this plan is worth examining, not whether the vulnerability is true.")

        # This is an intent review. Original and edited request paths are
        # checked again immediately before execution by approve_validation_step
        # and the scoped HTTP session.
        while True:
            action = _decision(
                input_fn,
                ("  Choice [d/a/e/r/?]: "
                 if audience == "guided" else
                 "  [a] approve  [e] edit steps  [r] reject  [d] defer (Enter): "),
                {"a": "approve", "e": "edit", "r": "reject", "d": "defer"},
                default="defer",
                help_text=("a continues to separate request approvals; e opens the advanced JSON editor; r skips this chain for this run; d/Enter defers without sending requests."
                           if audience == "guided" else
                           "Approve permits the listed validation plan. Reject or defer prevents execution."),
            )
            if action == "edit":
                print("  Enter a JSON array of replacement steps on one line.")
                try:
                    replacement = _parse_steps(input_fn("  Steps JSON: "), target, scope)
                except (EOFError, KeyboardInterrupt):
                    action = "defer"
                    review.update(status="deferred", action="defer", reason_code="review_interrupted")
                    break
                except ValueError as exc:
                    print(f"  Edit not applied: {exc}")
                    continue
                hypothesis.steps = replacement
                hypothesis.candidate_credentials_generated = False
                review.update(status="approved_edited", action="edit", reason_code="reviewer_corrected_plan")
                break
            if action == "approve":
                review.update(status="approved", action="approve", reason_code="evidence_supported")
            elif action == "reject":
                if audience == "guided":
                    reason = "reviewer_rejected"
                else:
                    reason = _decision(
                        input_fn,
                        "  Reject reason [u] unsupported  [c] contradicted  [s] scope concern  [d] duplicate  [o] other (Enter): ",
                        {"u": "unsupported_by_findings", "c": "contradicted_by_evidence",
                         "s": "scope_concern", "d": "duplicate_hypothesis", "o": "other"},
                        default="other",
                    )
                review.update(status="rejected", action="reject", reason_code=reason)
            else:
                if audience == "guided":
                    reason = "reviewer_deferred"
                else:
                    reason = _decision(
                        input_fn,
                        "  Defer reason [e] needs evidence  [t] target unavailable  [r] review later  [o] other (Enter): ",
                        {"e": "needs_more_evidence", "t": "target_unavailable",
                         "r": "review_later", "o": "other"},
                        default="other",
                    )
                review.update(status="deferred", action="defer", reason_code=reason)
            break

        review["reviewed_at"] = _now()
        hypothesis.human_review = review
        events.append({"kind": "hypothesis", "hypothesis_id": hypothesis_id,
                       "hypothesis_index": index,
                       "chain_type": hypothesis.chain_type, "action": review["action"],
                       "reason_code": review["reason_code"], "timestamp": review["reviewed_at"],
                       **({"candidate_id": candidate_id,
                          "review_tier": review.get("review_tier"),
                          "review_tier_policy_version": review.get("review_tier_policy_version")}
                          if candidate_id else {})})
        if review["status"].startswith("approved"):
            approved.append(hypothesis)
    return approved


def automated_preflight_hypotheses(hypotheses: list, target: str,
                                   events: list[dict], *, scope=None) -> list:
    """Return plans that pass the automated in-scope preflight."""
    return review_hypotheses(
        hypotheses, target, events, scope=scope, automated=True,
    )


def approve_validation_step(hypothesis, step_index: int, step: dict, target: str,
                            events: list[dict], *, scope=None, input_fn=None,
                            audience="guided", automated=False) -> bool:
    """Apply the human or automated check before an HTTP step can execute."""
    input_fn = input if input_fn is None else input_fn
    interactive = bool(getattr(sys.stdin, "isatty", lambda: False)()) or input_fn is not input
    review = getattr(hypothesis, "human_review", None) or {}
    hypothesis_id = review.get("hypothesis_id")
    if automated:
        action, reason = "auto_approve", "in_scope_bounded_step"
        try:
            if scope is None:
                raise ValueError("active scope unavailable")
            scope.check_active()
            checked = _safe_step(step, target, scope)
            step.clear()
            step.update(checked)
        except (ValueError, TypeError, AttributeError, ScopeViolation) as exc:
            action, reason = "blocked_scope", "automated_step_preflight_failed"
            reason += ": " + str(exc)[:160]
        record = {"kind": "validation_step", "hypothesis_id": hypothesis_id,
                  "chain_type": hypothesis.chain_type,
                  "step_index": step_index + 1, "action": action,
                  "reason_code": reason, "method": str(step.get("method", "GET")).upper(),
                  "timestamp": _now()}
        events.append(record)
        review.setdefault("steps", []).append({
            "hypothesis_id": hypothesis_id, "step_index": step_index + 1,
            "action": action, "reason_code": reason,
            "reviewed_at": record["timestamp"],
        })
        hypothesis.human_review = review
        if action == "blocked_scope":
            print(f"[automated validation] Step blocked for {hypothesis.chain_type}: {reason}")
            return False
        print(f"[automated validation] Sending in-scope step {step_index + 1} for {hypothesis.chain_type}")
        return True
    path = step.get("path") if isinstance(step, dict) else None
    if scope is not None and path and step.get("action") in (None, "upload_variants", "concurrent_burst"):
        try:
            scope.check_url(urljoin(target, str(path)))
        except (ValueError, ScopeViolation) as exc:
            timestamp = _now()
            events.append({"kind": "validation_step", "hypothesis_id": hypothesis_id,
                           "chain_type": hypothesis.chain_type,
                           "step_index": step_index + 1, "action": "blocked_scope",
                           "reason_code": "step_outside_scope", "timestamp": timestamp})
            review.setdefault("steps", []).append({
                "hypothesis_id": hypothesis_id, "step_index": step_index + 1,
                "action": "blocked_scope",
                "reason_code": "step_outside_scope", "reviewed_at": timestamp,
            })
            hypothesis.human_review = review
            print(f"  Human review blocked this step because it violates scope: {exc}")
            return False
    if isinstance(step, dict) and step.get("action") == "concurrent_burst":
        try:
            _safe_step(step, target, scope)
        except ValueError as exc:
            timestamp = _now()
            events.append({"kind": "validation_step", "hypothesis_id": hypothesis_id,
                           "chain_type": hypothesis.chain_type,
                           "step_index": step_index + 1, "action": "blocked_invalid",
                           "reason_code": "invalid_burst_step", "timestamp": timestamp})
            review.setdefault("steps", []).append({
                "hypothesis_id": hypothesis_id, "step_index": step_index + 1,
                "action": "blocked_invalid", "reason_code": "invalid_burst_step",
                "reviewed_at": timestamp,
            })
            hypothesis.human_review = review
            print(f"  Human review blocked this burst step: {exc}")
            return False
    if not interactive:
        action = "defer"
        reason = "review_requires_terminal"
    else:
        print(f"\n[human review] {hypothesis.chain_type} — validation step")
        print("  " + _step_description(step, step_index + 1))
        if audience == "guided" and isinstance(step, dict):
            note = _safe_display_text(step.get("note"), 220)
            if note:
                print("  Purpose suggested by the tool: " + note)
            for detail in _guided_request_details(step):
                print("  " + detail)
        if step.get("action") == "upload_variants":
            print("  Approval covers the bounded sequence: one POST per configured canary variant "
                  "until a marker is found, then up to four same-scope GET checks per accepted variant.")
            print("  GET paths disclosed by each response are not known yet; they will be checked against "
                  "scope and recorded in the observations before the next plan step.")
            for variant_index, variant in enumerate(step.get("variants") or [], 1):
                if not isinstance(variant, dict):
                    continue
                print(
                    f"  Variant {variant_index}: "
                    f"filename={variant.get('filename', 'canary.bin')}, "
                    f"content-type={variant.get('content_type', 'application/octet-stream')}"
                )
        if step.get("action") == "concurrent_burst":
            print("  Approval covers all listed requests in this burst. "
                  "The final-effect check is evaluated on each response.")
            if not step.get("confirm"):
                print("  No final-effect check is configured; this burst can record an observation only.")
        expected = step.get("expect") if isinstance(step, dict) else None
        if expected:
            print("  Expected assertion: " + json.dumps(expected, sort_keys=True)[:500])
            if expected.get("body_differs_from_unauthenticated") is True:
                print("  This reviewed check also sends one unauthenticated GET/HEAD baseline to the same route before the listed authenticated request.")
        confirmation = (step.get("confirm") or step.get("confirmation_assertions")) if isinstance(step, dict) else None
        if confirmation:
            print("  Final-effect assertion for the claim: " + json.dumps(confirmation, sort_keys=True)[:500])
        if audience == "guided":
            print("  What this step check can tell you: " + _guided_assertion_help(expected))
            if confirmation:
                print("  What the final-effect check can tell you: " + _guided_assertion_help(confirmation))
            print("  You are deciding whether to send this exact step to the target. A later result will be shown separately.")
            print("  If unsure, press Enter to defer. This step will not be sent.")
        action = _decision(
            input_fn,
            ("  [a] send request  [e] edit  [s] stop chain  [d] defer (Enter): "
             if audience == "guided" else
             "  [a] approve and send  [e] edit this step  [s] stop this chain  [d] defer (Enter): "),
            {"a": "approve", "e": "edit", "s": "stop", "d": "defer"},
            default="defer",
            help_text=("Approve sends the shown request or bounded action. Edit lets you change it within scope. Stop or defer sends nothing for this step and halts this chain."
                       if audience == "guided" else
                       "Approve sends the reviewed step. Edit rechecks scope. Stop or defer halts this chain."),
        )
        if action == "edit":
            while True:
                try:
                    edited = json.loads(input_fn("  Replacement step JSON: "))
                    edited = _safe_step(edited, target, scope)
                    step.clear()
                    step.update(edited)
                    break
                except (EOFError, KeyboardInterrupt):
                    action = "stop"
                    break
                except (json.JSONDecodeError, ValueError) as exc:
                    message = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
                    print(f"  Edit not applied: {message}")
        if action == "stop" and audience != "guided":
            reason = _decision(
                input_fn,
                "  Stop reason [u] unexpected response  [s] scope concern  [i] insufficient context  [o] other: ",
                {"u": "unexpected_observation", "s": "scope_concern",
                 "i": "insufficient_context", "o": "other"},
                default="other",
            )
        elif action == "edit":
            reason = "reviewer_corrected_step"
        elif action == "defer":
            reason = "reviewer_deferred"
        elif action == "stop":
            reason = "reviewer_stopped"
        else:
            reason = "reviewer_approved_step"

    record = {"kind": "validation_step", "hypothesis_id": hypothesis_id,
              "chain_type": hypothesis.chain_type,
              "step_index": step_index + 1, "action": action, "reason_code": reason,
              "method": str(step.get("method", "POST" if step.get("action") == "concurrent_burst"
                                     else "GET")).upper(), "timestamp": _now()}
    events.append(record)
    review.setdefault("steps", []).append({
        "hypothesis_id": hypothesis_id, "step_index": step_index + 1,
        "action": action, "reason_code": reason,
        "reviewed_at": record["timestamp"],
    })
    hypothesis.human_review = review
    return action in {"approve", "edit"}


def automated_approve_validation_step(hypothesis, step_index: int, step: dict,
                                      target: str, events: list[dict], *,
                                      scope=None) -> bool:
    """Scope-check and approve one bounded automated validation step."""
    return approve_validation_step(
        hypothesis, step_index, step, target, events,
        scope=scope, automated=True,
    )


def append_review_ledger(events: list[dict], run_id: str, target: str,
                         path: str | os.PathLike = "data/reviews/live-review-decisions.jsonl",
                         *, reviewer: str | None = None) -> str | None:
    """Persist only structured review decisions, without routes or response data."""
    if not events:
        return None
    normalized_reviewer = None
    if isinstance(reviewer, str):
        stripped = " ".join(reviewer.split())[:80]
        if stripped:
            normalized_reviewer = stripped
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(destination.parent, 0o700)
    except OSError:
        pass
    parsed = urlsplit(target)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    target_fingerprint = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:16]
    rows = []
    for event in events:
        record = {"run_id": run_id, "target_fingerprint": target_fingerprint, **event}
        if normalized_reviewer is not None and not record.get("reviewer"):
            record["reviewer"] = normalized_reviewer
        rows.append(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        for row in rows:
            os.write(descriptor, row.encode("utf-8"))
    finally:
        os.close(descriptor)
    os.chmod(destination, 0o600)
    return str(destination)


def review_final_outcomes(hypotheses: list, proposals: list[dict], events: list[dict], *,
                          input_fn=None, audience="guided"):
    """Record the person's final judgment separately from machine evidence."""
    input_fn = input if input_fn is None else input_fn
    interactive = bool(getattr(sys.stdin, "isatty", lambda: False)()) or input_fn is not input
    candidates = []
    for h in hypotheses:
        review = h.human_review or {}
        if review.get("status", "").startswith("approved"):
            candidates.append((review.get("hypothesis_id"), h.chain_type, h, None))
    for proposal in proposals:
        candidates.append((proposal.get("proposal_id"), "finding_first", None, proposal))
    for candidate_id, kind, hypothesis, proposal in candidates:
        if not interactive:
            action, reason = "deferred", "review_requires_terminal"
        else:
            print(f"\n[final review] {candidate_id}: {kind}")
            if hypothesis is not None:
                if audience == "guided":
                    print("  What the automated checks found: " +
                          _guided_outcome(hypothesis.status, hypothesis.validation_reason or ""))
                    print(f"  Recorded responses: {len(hypothesis.evidence)}. Your judgment is separate from the machine result.")
                else:
                    print(f"  Machine result: {hypothesis.status}; {hypothesis.validation_reason}")
                    print(f"  Observations: {len(hypothesis.evidence)}; human judgment does not change the machine grade.")
            else:
                print("  [ADVISORY — no automated validation; reviewer judgment only]")
                print(f"  Advisory claim: {proposal.get('claim', '')}")
                print("  Supporting findings: " + ", ".join(proposal.get("supporting_finding_ids", [])))
                print("  Relationship: " + proposal.get("relationship", ""))
                for label, key in (("Assumptions", "assumptions"), ("Missing evidence", "missing_evidence"),
                                   ("Review procedure", "review_procedure")):
                    if proposal.get(key):
                        print(f"  {label}: " + "; ".join(proposal[key]))
            if audience == "guided":
                print("  Your final judgment is separate from the automated evidence grade:")
                print("    validated = evidence supports the full claim; rejected = evidence contradicts it;")
                print("    partial = only an intermediate effect is supported; inconclusive = cannot decide; defer = no conclusion.")
            action = _decision(input_fn,
                ("  [v] evidence supports it  [r] evidence rejects it  [p] partly supported  [i] unsure  [d] defer (Enter): "
                 if audience == "guided" else
                 "  [v] validated  [r] rejected  [p] partial  [i] inconclusive  [d] defer (Enter): "),
                {"v": "validated", "r": "rejected", "p": "partial", "i": "inconclusive", "d": "deferred"},
                default="deferred",
                help_text=("Choose validated only if the evidence supports the stated outcome. Partial means an intermediate effect was observed. Inconclusive means evidence is insufficient. Defer records no conclusion."
                           if audience == "guided" else
                           "Final human judgment is recorded separately from the machine evidence grade."),
            )
            if audience == "guided":
                reason = "reviewer_judgment"
            else:
                reason = _decision(input_fn,
                    "  Reason [s] supported  [c] contradicted  [m] missing evidence  [o] other (Enter): ",
                    {"s": "supported", "c": "contradicted", "m": "missing_evidence", "o": "other"},
                    default="other")
        timestamp = _now()
        record = {"kind": "final_outcome", "hypothesis_id": candidate_id, "chain_type": kind,
                  "action": action, "reason_code": reason, "timestamp": timestamp}
        events.append(record)
        if hypothesis is not None:
            hypothesis.human_review["final_outcome"] = {"action": action, "reason_code": reason,
                                                        "reviewed_at": timestamp}
        else:
            proposal["outcome"] = action
            proposal["human_review"] = {"action": action, "reason_code": reason, "reviewed_at": timestamp}
