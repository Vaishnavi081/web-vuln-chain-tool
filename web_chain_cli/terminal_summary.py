"""CLI presentation of scan observations and validation limits.

This module only formats recorded data. It does not make requests or upgrade
the pipeline's validation status.
"""
from collections import Counter
import json
import re
import shlex
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

from config.settings import chain_presentation


STATUSES = {"confirmed", "observed", "suspected", "inconclusive", "failed", "pending"}
IMPORTANT_CLASSES = {"authn", "authz", "exposure", "injection"}


def _clean(value, limit=180):
    """Collapse untrusted text and remove terminal control characters."""
    text = " ".join(str(value or "").split())
    text = "".join(char if char.isprintable() else " " for char in text)
    return " ".join(text.split())[:limit]


def _bold(value, enabled):
    return f"\033[1m{value}\033[0m" if enabled else str(value)


def _route(value):
    """Display only an HTTP path; omit hosts, credentials, queries and fragments."""
    text = str(value or "")
    if text.startswith(("http://", "https://")):
        try:
            path = urlsplit(text).path or "/"
        except ValueError:
            return "[route unavailable]"
    elif text.startswith("/"):
        try:
            path = urlsplit(text).path or "/"
        except ValueError:
            return "[route unavailable]"
    else:
        return "[route unavailable]"
    safe_parts = []
    for part in path.split("/"):
        decoded = unquote(part)
        if (len(decoded) >= 16 or "@" in decoded
                or re.search(r"token|secret|password|credential|session|api.?key", decoded, re.I)):
            safe_parts.append("[redacted]")
        else:
            safe_parts.append(part)
    return _clean("/".join(safe_parts), 120)


def _target_label(target):
    """Render a target without userinfo, query parameters, or fragments."""
    if not target:
        return "target unavailable"
    try:
        parsed = urlsplit(str(target))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "target unavailable"
        host = parsed.hostname
        if parsed.port:
            host += f":{parsed.port}"
        return _clean(f"{parsed.scheme}://{host}{_route(parsed.path or '/')}", 180)
    except ValueError:
        return "target unavailable"


def _field(item, name, default=None):
    return item.get(name, default) if isinstance(item, dict) else getattr(item, name, default)


def _step_label(step, index):
    if not isinstance(step, dict):
        return f"Step {index}: details unavailable"
    action = step.get("action")
    if action == "forge_jwt":
        return f"Step {index}: local token-forging action (no HTTP request)"
    method = _clean(step.get("method", "GET"), 12).upper()
    path = _route(step.get("path") or step.get("url"))
    label = f"Step {index}: {method} {path}"
    headers = step.get("headers") if isinstance(step.get("headers"), dict) else {}
    content_type = next((value for key, value in headers.items()
                         if str(key).lower() == "content-type"), "")
    body = step.get("body")
    if body is not None:
        kind = step.get("body_format") or content_type or "request body"
        label += f" [{_clean(kind, 48)}; body redacted]"
    return label


_SECRET_FIELDS = ("password", "passwd", "token", "secret", "cookie", "authorization",
                  "api_key", "apikey", "credential", "session")


def _safe_request_path(value):
    """Keep a request path/query shape while replacing query values."""
    text = str(value or "")
    try:
        parsed = urlsplit(text)
    except ValueError:
        return "/"
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if parsed.query:
        try:
            raw_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        except ValueError:
            raw_pairs = []
        if not raw_pairs:
            raw_pairs = [
                (part.split("=", 1)[0], part.split("=", 1)[1] if "=" in part else "")
                for part in parsed.query.split("&") if part
            ]
        safe_pairs = [
            f"{name}={raw_val}" if re.fullmatch(r"<[A-Z0-9_]+>", raw_val) else f"{name}=BENIGN_CANARY"
            for name, raw_val in raw_pairs if name
        ]
        if safe_pairs:
            path += "?" + "&".join(safe_pairs)
    return path


def _target_url(target, path):
    parsed = urlsplit(str(target or ""))
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else "<TARGET_ORIGIN>"
    safe_path = _safe_request_path(path)
    return origin + safe_path


def _redact_payload(value, key=""):
    if any(term in str(key).casefold() for term in _SECRET_FIELDS):
        return "<AUTHORIZED_TEST_VALUE>"
    if isinstance(value, dict):
        return {str(k): _redact_payload(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_payload(v, key) for v in value]
    return value


def _curl_command(step, target, *, safe=True):
    """Render a copy/paste request without echoing captured credentials."""
    if not isinstance(step, dict):
        return "# Request details unavailable"
    if step.get("action") == "forge_jwt":
        return "# Local action: forge the candidate token, then bind it to the next step"
    method = str(step.get("method", "GET")).upper()
    url = _target_url(target, step.get("path") or step.get("url") or "/")
    parts = ["curl -sS -i", "-X", shlex.quote(method), shlex.quote(url)]
    headers = step.get("headers") if isinstance(step.get("headers"), dict) else {}
    for key, value in headers.items():
        rendered = ("<CAPTURED_SESSION>" if safe and any(term in str(key).casefold()
                    for term in _SECRET_FIELDS) else str(value))
        parts.extend(["-H", shlex.quote(f"{key}: {rendered}")])
    body = _redact_payload(step.get("body")) if safe else step.get("body")
    if body is not None:
        content_type = next((str(value).casefold() for key, value in headers.items()
                             if str(key).casefold() == "content-type"), "")
        if isinstance(body, dict) and "application/x-www-form-urlencoded" in content_type:
            parts.extend(["--data", shlex.quote(urlencode(body, doseq=True))])
        elif isinstance(body, (dict, list)):
            if not any(str(key).casefold() == "content-type" for key in headers):
                parts.extend(["-H", shlex.quote("Content-Type: application/json")])
            parts.extend(["--data", shlex.quote(json.dumps(body, sort_keys=True))])
        else:
            parts.extend(["--data", shlex.quote(str(body))])
    return " ".join(parts)


_PLAIN_CLASS_NAMES = {
    "exposure": "Potential sensitive data exposure",
    "authn": "Authentication boundary observation",
    "authz": "Access control / authorization surface",
    "session": "Session / token handling observation",
    "injection": "Potential injection surface",
    "data_flow": "Data flow / redirect / fetch surface",
    "client_policy": "Browser security policy / CORS observation",
    "availability": "State / availability observation",
    "configuration": "Configuration / surface observation",
}

_GRADE_RANK = {"E2": 0, "E1": 1, "E0": 2, "NA": 3}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
_CLASS_RANK = {
    "exposure": 0, "authz": 1, "injection": 2, "authn": 3,
    "session": 4, "data_flow": 5, "client_policy": 6, "availability": 7, "configuration": 8,
}


def _why_no_chain_confirmed(hypotheses, assessments):
    """Return plain-language reasons why no exploit chain was confirmed."""
    if not hypotheses:
        return ["No multi-step chain hypotheses were proposed from the observed surface."]
    reasons = Counter()
    failed_statuses = []
    for hypothesis, assessment in zip(hypotheses, assessments):
        status = str(_field(hypothesis, "status", "unknown")).lower()
        review = _field(hypothesis, "human_review", {}) or {}
        review_status = str(review.get("status") or "").lower() if isinstance(review, dict) else ""
        evidence = _field(hypothesis, "evidence", []) or []
        if review_status == "held_automated":
            reasons["held by automated scope preflight"] += 1
        elif review_status in {"deferred", "rejected", "stopped"}:
            reasons[f"{review_status} during human review"] += 1
        elif assessment.get("grade") == "NA":
            reasons["not assessable due to network/transport errors (NA)"] += 1
        elif status == "confirmed" and assessment.get("grade") != "E2":
            reasons["single passing check without independent corroboration (below E2)"] += 1
        elif status == "observed":
            reasons["intermediate effect observed (E1), but final-effect check did not confirm a full chain"] += 1
        elif status == "failed":
            last_code = next(
                (event.get("status_code") for event in reversed(evidence)
                 if isinstance(event, dict) and type(event.get("status_code")) is int),
                None,
            )
            if last_code is not None:
                failed_statuses.append(f"HTTP {last_code}")
            reasons["validation step assertion failed"] += 1
        elif status == "inconclusive":
            reasons["validation was inconclusive (incomplete evidence or interrupted run)"] += 1
        else:
            reasons[f"remained {status}"] += 1
    lines = [f"{count} hypothesis(es): {text}" for text, count in reasons.most_common()]
    if failed_statuses:
        status_counts = Counter(failed_statuses)
        summary = ", ".join(f"{code}×{count}" for code, count in status_counts.most_common(4))
        lines.append(f"Last observed failure responses: {summary}")
    return lines


def _is_actionable_finding(finding):
    if not isinstance(finding, dict):
        return False
    if finding.get("spa_fallback") or finding.get("type") == "spa_fallback_group":
        return False
    grade = str(finding.get("evidence_grade") or "E0")
    if grade == "NA":
        return False
    kind = str(finding.get("type") or "").lower()
    if grade == "E0" and kind in {"live_response", "endpoint", "hidden_endpoint",
                                   "discovered_endpoint", "parameter", "configuration"}:
        return False
    severity = str(finding.get("severity") or "").lower()
    if grade in {"E2", "E1"}:
        return True
    if severity in {"critical", "high", "medium", "low"}:
        return True
    if kind in {"credential_exposure", "token_leak", "partial_finding"}:
        return True
    # A class or route label by itself is only a discovery hint. Keep it out of
    # the beginner-facing bug list until there is a stronger observation.
    return False


def _finding_priority(finding):
    grade = str(finding.get("evidence_grade") or "E0")
    severity = str(finding.get("severity") or "").lower()
    primary = str(finding.get("primary_class") or "").lower()
    return (_GRADE_RANK.get(grade, 4), _SEVERITY_RANK.get(severity, 5),
            _CLASS_RANK.get(primary, 9), str(finding.get("finding_id") or ""))


def _render_individual_findings_fallback(findings, hypotheses, assessments, target, color):
    """Render a clear, prioritized single-bug section when chaining is not confirmed."""
    lines = ["", _bold("INDIVIDUAL FINDINGS (chaining not confirmed)", color)]
    lines.append("  Why chaining was not confirmed:")
    for reason in _why_no_chain_confirmed(hypotheses, assessments):
        lines.append(f"    - {reason}")

    actionable = sorted(
        (item for item in findings if _is_actionable_finding(item)),
        key=_finding_priority,
    )
    omitted_count = sum(isinstance(item, dict) for item in findings) - len(actionable)
    if not actionable:
        lines.append("  No actionable standalone bugs or strong signals were recorded.")
        if omitted_count:
            lines.append(f"  ({omitted_count} discovery-only endpoint(s) / SPA fallback(s) listed in FINDINGS below.)")
        return lines

    lines.append(
        f"  Showing {min(len(actionable), 15)} of {len(actionable)} prioritized standalone finding(s) "
        "in plain language with steps to reproduce:"
    )
    for index, finding in enumerate(actionable[:15], 1):
        fid = _clean(finding.get("finding_id") or finding.get("id") or f"F-{index:03d}", 32)
        primary = str(finding.get("primary_class") or "configuration").lower()
        friendly = _PLAIN_CLASS_NAMES.get(primary, primary.replace("_", " "))
        grade = _clean(finding.get("evidence_grade") or "E0", 8)
        severity = _clean(finding.get("severity") or "unrated", 16)
        route = _route(finding.get("value"))
        lines.append("  " + _bold(
            f"{index}. [{fid}] {friendly} at {route} (grade={grade}, severity={severity})",
            color,
        ))
        establishes = finding.get("what_this_establishes")
        unvalidated = finding.get("what_this_does_not_establish")
        if establishes:
            lines.append("     What was found: " + _clean(establishes, 260))
        if unvalidated:
            lines.append("     Not yet proven: " + _clean(unvalidated, 260))
        steps = finding.get("validation_steps") or []
        if steps:
            lines.append("     Steps to reproduce:")
            for s_idx, step in enumerate(steps, 1):
                if not isinstance(step, dict):
                    continue
                lines.append(f"       {s_idx}) {_clean(step.get('title', 'Check'), 120)}")
                lines.append(f"          {_curl_command(step, target)}")
                lines.append(f"          Expected: {_clean(step.get('expected', 'Compare the response.'), 240)}")
        else:
            lines.append("     Steps to reproduce: No automated replay template available for this observation.")
    if len(actionable) > 15:
        lines.append(f"  ... plus {len(actionable) - 15} more actionable finding(s) in FINDINGS below.")
    if omitted_count > 0:
        lines.append(f"  ({omitted_count} discovery-only endpoint(s) / SPA fallback(s) omitted from this bug list; see FINDINGS below.)")
    return lines


def _event_label(event, index):
    if not isinstance(event, dict):
        return f"Observation {index}: details unavailable"
    method = _clean(event.get("method", "HTTP"), 12).upper()
    path = _route(event.get("url"))
    code = event.get("status_code")
    result = f"{method} {path}"
    if type(code) is int and 100 <= code <= 599:
        result += f" → HTTP {code}"
    elif event.get("error") in {"transport", "dependency", "action", "scope"}:
        result += f" → {event['error']} error"
    assertions = event.get("assertions")
    if isinstance(assertions, list) and assertions:
        passed = sum(isinstance(record, dict) and record.get("passed") is True
                     for record in assertions)
        result += f"; assertions {passed}/{len(assertions)} passed"
    if type(event.get("confirmation_ok")) is bool:
        result += "; final-effect assertion " + ("passed" if event["confirmation_ok"] else "failed")
    return f"Observation {index}: {_clean(result, 220)}"


def _render_detailed_summary(finding_count, scanner_status, metrics, statuses, findings=None,
                   hypotheses=None, *, target=None, duration_seconds=None,
                   summary_only=False, guidance=False, belief_state=None,
                   planner_report=None, human_review_events=None,
                   validation_control_events=None, proposals=None, color=False):
    """Render a readable, evidence-bounded CLI summary.

    ``summary_only`` omits per-finding and per-hypothesis detail while keeping
    aggregate coverage, outcomes and evidence grades on screen.
    """
    findings = findings or []
    hypotheses = hypotheses or []
    proposals = proposals or []
    outcomes = Counter(statuses)
    lines = ["", "SCAN RESULT — " + _target_label(target)]
    if duration_seconds is not None:
        lines.append(f"Duration: {max(0.0, float(duration_seconds)):.1f}s")
    lines.append("Scanners: " + (", ".join(
        f"{_clean(name, 24)}={_clean(status, 24)}"
        for name, status in sorted((scanner_status or {}).items())
    ) or "status unavailable"))
    lines.append(f"Scanner completion: {metrics.get('scanner_completion', 'unknown')}")
    review_audience = metrics.get("review_audience")
    if review_audience in {"guided", "professional"}:
        style = "Guided learning" if review_audience == "guided" else "Professional"
        version = metrics.get("review_prompt_version")
        lines.append("Review style: " + style + (f" ({version})" if version else ""))
    review_events = (validation_control_events if validation_control_events is not None
                     else human_review_events or [])
    plan_events = [item for item in review_events
                   if isinstance(item, dict) and item.get("kind") == "hypothesis"]
    step_events = [item for item in review_events
                   if isinstance(item, dict) and item.get("kind") == "validation_step"]
    if metrics.get("validation_mode") == "automated":
        plan_counts = Counter(item.get("action", "unknown") for item in plan_events)
        step_counts = Counter(item.get("action", "unknown") for item in step_events)
        lines.append(
            "Automated validation: "
            f"plans approved={plan_counts.get('auto_approve', 0)}, "
            f"held={plan_counts.get('hold', 0)}; "
            f"requests approved={step_counts.get('auto_approve', 0)}, "
            f"blocked={step_counts.get('blocked_scope', 0)}"
        )
    elif plan_events or step_events:
        plan_counts = Counter(item.get("action", "unknown") for item in plan_events)
        step_counts = Counter(item.get("action", "unknown") for item in step_events)
        lines.append(
            "Human review: "
            f"plans approved={plan_counts.get('approve', 0)}, "
            f"edited={plan_counts.get('edit', 0)}, "
            f"rejected={plan_counts.get('reject', 0)}, "
            f"deferred={plan_counts.get('defer', 0)}; "
            f"steps approved={step_counts.get('approve', 0)}, "
            f"edited={step_counts.get('edit', 0)}, "
            f"stopped={step_counts.get('stop', 0)}, "
            f"scope-blocked={step_counts.get('blocked_scope', 0)}"
        )
    else:
        lines.append("Human review: no hypotheses required a decision")
    final_events = [item for item in review_events
                    if isinstance(item, dict) and item.get("kind") == "final_outcome"]
    if final_events:
        final_counts = Counter(item.get("action", "unknown") for item in final_events)
        lines.append("Final human judgments: " + ", ".join(
            f"{_clean(key, 24)}={count}" for key, count in sorted(final_counts.items())))
    ledger = metrics.get("review_ledger_evaluation")
    if isinstance(ledger, dict) and "joined" in ledger:
        lines.append("Review ledger joined for this run; accuracy requires independent labels.")
    rag_enabled = metrics.get("rag_enabled")
    llm_enabled = metrics.get("llm_enabled")
    if rag_enabled is not None or llm_enabled is not None:
        rag_label = "TF-IDF RAG enabled" if rag_enabled else "TF-IDF RAG disabled"
        llm_label = "LLM enabled" if llm_enabled else "LLM disabled"
        lines.append(f"Reasoning: {rag_label}; {llm_label}; mode={_clean(metrics.get('reasoning_mode', 'unknown'), 24)}")
    planner = planner_report if isinstance(planner_report, dict) else {}
    comparison = planner.get("comparison") if isinstance(planner, dict) else None
    if isinstance(comparison, dict):
        lines.append(
            "Planner (candidate-only): "
            f"graph={comparison.get('graph_chain_count', 0)}, "
            f"pddl={comparison.get('pddl_chain_count', 0)}, "
            f"overlap={len(comparison.get('overlap') or [])}, "
            f"graph_only={len(comparison.get('graph_only') or [])}, "
            f"pddl_only={len(comparison.get('pddl_only') or [])}; "
            f"semantics={_clean(planner.get('semantics', 'unknown'), 64)}"
        )
        lines.append("Planner actions were not executed; plans remain hypotheses requiring validation.")
    scope = metrics.get("scope")
    if isinstance(scope, dict):
        budget = scope.get("total_http_request_budget", scope.get("python_http_request_budget"))
        used = scope.get("total_http_requests", scope.get("python_http_requests", 0))
        total_requests = f"{used}/{budget}" if budget is not None else f"{used}/unlimited"
        reserve = scope.get("validation_request_reserve", 0)
        rates = scope.get("scanner_requests_per_second") or {}
        rate_text = ", ".join(f"{_clean(name, 16)}={rate}/s"
                               for name, rate in sorted(rates.items())) or "tool defaults"
        scanner_allowlist = scope.get("allowed_scanners", "all selected")
        if isinstance(scanner_allowlist, list):
            scanner_allowlist = ",".join(scanner_allowlist) or "none"
        run_rate = scope.get("requests_per_second", scope.get("python_requests_per_second"))
        run_rate_text = f" at {run_rate:g}/s" if type(run_rate) in (float, int) else ""
        scanner_counts = scope.get("scanner_request_counts") or {}
        scanner_count_text = ", ".join(
            f"{_clean(name, 16)}={count}"
            for name, count in sorted(scanner_counts.items())
            if isinstance(count, int)
        ) or "none"
        switch = ("active" if scope.get("kill_switch_active") else
                  "armed" if scope.get("kill_switch_enabled") else "off")
        lines.append(
            f"Scope controls: origins={scope.get('allowed_origin_count', 0)}; "
            f"denied paths={scope.get('denied_path_count', 0)}; scanners={_clean(scanner_allowlist, 80)}; "
            f"total requests {total_requests}{run_rate_text}; validation reserve={reserve}; "
            f"scanner rates {rate_text}; "
            f"audit {'on' if scope.get('audit_log_enabled') else 'off'}; kill switch {switch}"
        )
        lines.append(f"Request counts by scanner: {scanner_count_text}")
        lines.append(
            "Response data received: "
            f"{scope.get('total_response_bytes', 0)}/"
            f"{scope.get('max_total_response_bytes', 'unlimited')} bytes; "
            f"run deadline={scope.get('max_run_seconds', 'unlimited')}s"
        )

    classes = metrics.get("finding_class_counts") or {}
    nonzero = [f"{_clean(name, 32)}={count}" for name, count in sorted(classes.items()) if count]
    lines.append(f"Findings recorded: {finding_count}")
    lines.append("Finding classes: " + (", ".join(nonzero) or "none recorded"))
    gaps = metrics.get("coverage_gaps") or []
    lines.append("Coverage gaps: " + (", ".join(_clean(gap, 40) for gap in gaps)
                                      or "none recorded"))
    if gaps:
        lines.append("Gaps mean no finding or mapped hypothesis was recorded for those classes; they are unknowns.")

    individual_grades = Counter(
        item.get("evidence_grade", "E0") for item in findings
        if isinstance(item, dict)
    )
    lines.append("Individual finding evidence (separate from chain evidence): " + ", ".join(
        f"{grade}={individual_grades.get(grade, 0)}" for grade in ("NA", "E0", "E1", "E2")
    ))
    lines.append("E2 findings are independently corroborated; chain evidence is never copied onto a finding.")
    confirmed_findings = [item for item in findings if isinstance(item, dict)
                          and item.get("evidence_grade") == "E2"]
    lines.append("Individually verified findings (E2): " + (
        "; ".join(
            f"[{_clean(item.get('finding_id') or item.get('id'), 32)}] "
            f"{_clean(item.get('type', 'finding'), 64)} at {_route(item.get('value'))}"
            for item in confirmed_findings[:8]
        ) or "none independently corroborated"
    ))
    if len(confirmed_findings) > 8:
        lines.append(f"  plus {len(confirmed_findings) - 8} more E2 finding(s)")
    strong_single_findings = [item for item in findings if isinstance(item, dict)
                              and item.get("evidence_grade") == "E1"]
    if strong_single_findings:
        lines.append("Strong single observations (E1; not independently verified): " + "; ".join(
            f"[{_clean(item.get('finding_id') or item.get('id'), 32)}] "
            f"{_clean(item.get('type', 'finding'), 64)} at {_route(item.get('value'))}"
            for item in strong_single_findings[:8]
        ))
        if len(strong_single_findings) > 8:
            lines.append(f"  plus {len(strong_single_findings) - 8} more E1 finding(s)")
    lines.append("HTTP 200/201 reachability alone is E0, not a confirmed vulnerability.")

    lines.append(f"Chain hypotheses: {sum(outcomes.values())}")
    lines.append("Recorded validation outcomes: " + (", ".join(
        f"{_clean(status, 24)}={count}" for status, count in sorted(outcomes.items())
    ) or "none; no hypotheses to validate"))
    lines.append(f"Partial chain results: {metrics.get('partial_chains', 0)}")

    from validation.evidence import evidence_assessment
    assessments = [evidence_assessment(
        _field(h, "evidence", []) or [], status=_field(h, "status")
    ) for h in hypotheses]
    grades = Counter(result["grade"] for result in assessments)
    lines.append("Evidence grades: " + ", ".join(
        f"{key}={grades.get(key, 0)}" for key in ("NA", "E0", "E1", "E2")
    ))
    lines.append(f"Independently corroborated (E2): {grades.get('E2', 0)}")
    needs_review = sum(bool(result["review_requirements"]) for result in assessments)
    lines.append(f"Hypotheses still needing evidence review: {needs_review}")
    lines.append("E0 = no strong passing assertion; E1 = strong assertion observed once; "
                 "E2 = strong final-effect assertion plus a separate corroborating response.")
    if grades.get("NA", 0):
        lines.append("NA = not assessable because no HTTP response was recorded before transport failure.")
    if metrics.get("lab_oracle_enabled"):
        lines.append("Seeded lab-oracle checks are separate from E0-E2 response grades; only signed, mapped canary matches set confirmed in oracle mode.")
        lines.append("Validation limits: no callback oracle or negative controls; human approval is a review gate, not independent proof.")
    else:
        lines.append("A pipeline status of confirmed is not independent verification unless the grade is E2.")
        lines.append("Validation limits: no lab/callback oracle or negative controls; "
                     "a single passing final assertion can set pipeline status to confirmed.")
    belief_state = belief_state if isinstance(belief_state, dict) else {}
    belief_counts = belief_state.get("truth_counts", {})
    if isinstance(belief_counts, dict):
        lines.append("Belief facts (true/false/unknown): " + "/".join(
            str(belief_counts.get(key, 0)) for key in ("true", "false", "unknown")
        ))
    if metrics.get("lab_oracle_enabled"):
        oracle_counts = Counter()
        for state in belief_state.get("hypotheses", {}).values():
            for fact in state.get("facts", []):
                if isinstance(fact, dict) and fact.get("predicate") == "seeded_lab_effect":
                    oracle_counts[fact.get("truth", "unknown")] += 1
        lines.append("Seeded lab effects (match / mismatch / unknown): "
                     + f"{oracle_counts.get('true', 0)} / {oracle_counts.get('false', 0)} / "
                     + f"{oracle_counts.get('unknown', 0)}")

    if not summary_only:
        chain_confirmed = any(_field(item, "status", "") == "confirmed" for item in hypotheses)
        if not chain_confirmed:
            lines.extend(_render_individual_findings_fallback(
                findings, hypotheses, assessments, target, color,
            ))

        lines.extend(["", f"FINDINGS ({len(findings)})"])
        if findings:
            for index, finding in enumerate(findings, 1):
                if not isinstance(finding, dict):
                    continue
                fid = _clean(finding.get("finding_id") or finding.get("id") or f"F-{index:03d}", 32)
                primary = _clean(finding.get("primary_class", "unknown"), 32)
                kind = _clean(finding.get("type", "observation"), 48)
                source = _clean(finding.get("source", "unknown"), 32)
                route = _route(finding.get("value"))
                important = primary in IMPORTANT_CLASSES or kind == "credential_exposure"
                label = f"[{fid}] {primary} | {kind} | {source} | {route}"
                lines.append("  " + _bold(label, color and important))
                if kind == "credential_exposure":
                    lines.append("    Credential-like pair detected; values are redacted."
                                 " Validity and privilege are unknown.")
                establishes = finding.get("what_this_establishes")
                unvalidated = finding.get("what_this_does_not_establish")
                if establishes:
                    lines.append("    Means: " + _clean(establishes, 240))
                if unvalidated:
                    lines.append("    Still unvalidated: " + _clean(unvalidated, 240))
                guidance_sources = finding.get("guidance_sources") or []
                if guidance_sources:
                    lines.append("    Related guidance (general reference):")
                    for source_card in guidance_sources[:2]:
                        if not isinstance(source_card, dict):
                            continue
                        lines.append(
                            f"      [{_clean(source_card.get('id', 'source'), 40)}] "
                            f"{_clean(source_card.get('title', 'Guidance'), 120)}"
                        )
                        lines.append("         " + _clean(source_card.get("summary"), 220))
                        lines.append("         Limit: " + _clean(source_card.get("limit"), 200))
                        if source_card.get("url"):
                            lines.append("         Source: " + _clean(source_card.get("url"), 220))
                context = finding.get("response_context")
                for product in ((context.get("products") or []) if isinstance(context, dict) else []):
                    if isinstance(product, dict):
                        label = _clean(product.get("product"), 80)
                        version = _clean(product.get("version") or "unknown", 80)
                        lines.append(f"    Response header reports product {label}, version {version}.")
                for product in finding.get("product_metadata") or []:
                    if isinstance(product, dict):
                        label = _clean(product.get("product") or "unknown", 80)
                        version = _clean(product.get("version") or "unknown", 80)
                        lines.append(f"    Scanner template metadata lists product {label}, version {version}.")
                code = context.get("status") if isinstance(context, dict) else None
                if type(code) is int and 100 <= code <= 599:
                    lines.append(f"    Recorded response: HTTP {code}; this is observation metadata, not proof of impact.")
                if finding.get("evidence_status"):
                    lines.append("    Finding evidence status: " + _clean(finding["evidence_status"], 48))
                if finding.get("evidence_grade"):
                    lines.append(
                        f"    Individual evidence grade: {_clean(finding['evidence_grade'], 8)} — "
                        f"{_clean(finding.get('verification_state', 'unknown'), 40)}"
                    )
                    requirements = finding.get("evidence_review_requirements") or []
                    if requirements:
                        lines.append("    Still unvalidated: " + "; ".join(
                            _clean(item, 100) for item in requirements
                        ))
                validation_steps = finding.get("validation_steps") or []
                if validation_steps:
                    lines.append("    Reproducible validation steps (safe replay/comparison):")
                    for step_index, validation_step in enumerate(validation_steps, 1):
                        if not isinstance(validation_step, dict):
                            continue
                        command = _curl_command(validation_step, target)
                        lines.append(f"      {step_index}. {_clean(validation_step.get('title', 'Check'), 120)}")
                        lines.append(f"         Run: {command}")
                        lines.append(f"         Check: {_clean(validation_step.get('expected', 'Compare the recorded response.'), 240)}")
        else:
            lines.append("  No normalized findings were recorded.")

        lines.extend(["", f"CHAIN HYPOTHESES ({len(hypotheses)})"])
        if hypotheses:
            for index, (hypothesis, assessment) in enumerate(zip(hypotheses, assessments), 1):
                chain = _clean(_field(hypothesis, "chain_type", "unknown"), 72)
                status = _field(hypothesis, "status", "unknown")
                status = status if status in STATUSES else "unknown"
                evidence = _field(hypothesis, "evidence", []) or []
                output = _field(hypothesis, "to_dict")
                details = output() if callable(output) else (hypothesis if isinstance(hypothesis, dict) else {})
                outcome = details.get("outcome", status) if isinstance(details, dict) else status
                confidence = _field(hypothesis, "confidence")
                source = _clean(_field(hypothesis, "source", "unknown"), 32)
                lines.append("  " + _bold(f"[H-{index}] {chain}", color))
                status_label = f"Status: {_clean(status, 24)} (outcome: {_clean(outcome, 24)})"
                if type(confidence) in (int, float):
                    status_label += f" | confidence: {confidence:.2f}"
                lines.append("    " + _bold(status_label, color))
                lines.append(f"    Proposed by: {source} (proposal, not evidence)")
                human_review = (details.get("validation_control") or details.get("human_review")
                                if isinstance(details, dict) else {})
                automated_control = (isinstance(human_review, dict) and (
                    str(human_review.get("status", "")).endswith("automated")
                    or human_review.get("status") == "approved_tier_a_auto"
                    or str(human_review.get("approval_mode", "")).startswith("automatic")
                ))
                if automated_control:
                    lines.append("    Automated control: " +
                                 _clean(human_review.get("status"), 48))
                    reviewed_steps = human_review.get("steps") or []
                    if reviewed_steps:
                        lines.append("    Automated request gates: " + "; ".join(
                            f"step {item.get('step_index', '?')}="
                            f"{_clean(item.get('action', 'unknown'), 24)}"
                            for item in reviewed_steps[:12] if isinstance(item, dict)
                        ))
                elif isinstance(human_review, dict) and human_review.get("status"):
                    lines.append(
                        "    Human decision: "
                        f"{_clean(human_review.get('status'), 48)}"
                    )
                    if human_review.get("final_outcome"):
                        lines.append("    Final human judgment: " + _clean(
                            human_review["final_outcome"].get("action"), 48))
                    reviewed_steps = human_review.get("steps") or []
                    if reviewed_steps:
                        lines.append("    Validation step reviews: " + "; ".join(
                            f"step {item.get('step_index', '?')}="
                            f"{_clean(item.get('action', 'unknown'), 24)}"
                            for item in reviewed_steps[:12] if isinstance(item, dict)
                        ))
                react_trace = details.get("react_trace") if isinstance(details, dict) else []
                if isinstance(react_trace, list) and react_trace:
                    lines.append("    ReAct decisions after observations:")
                    for react_item in react_trace[:4]:
                        if not isinstance(react_item, dict):
                            continue
                        lines.append(
                            f"      after step {react_item.get('after_step', '?')}: "
                            f"{_clean(react_item.get('decision', 'unknown'), 16)} — "
                            f"{_clean(react_item.get('reason'), 220)}"
                        )
                rag_context = details.get("rag_context") if isinstance(details, dict) else {}
                if isinstance(rag_context, dict) and rag_context.get("enabled"):
                    retrieved_ids = rag_context.get("retrieved_finding_ids") or []
                    lines.append(
                        "    RAG context: "
                        f"retrieved {rag_context.get('retrieved_count', len(retrieved_ids))}/"
                        f"{rag_context.get('candidate_count', '?')} findings"
                        + (f" ({', '.join(_clean(item, 32) for item in retrieved_ids[:8])}"
                           + (", …" if len(retrieved_ids) > 8 else "") + ")" if retrieved_ids else "")
                    )
                    guidance_sources = rag_context.get("guidance_sources") or []
                    if guidance_sources:
                        lines.append("    RAG guidance references (general background):")
                        for source in guidance_sources[:3]:
                            if not isinstance(source, dict):
                                continue
                            lines.append(
                                f"      [{_clean(source.get('id', 'source'), 40)}] "
                                f"{_clean(source.get('title', 'Guidance source'), 120)}"
                            )
                            lines.append("         " + _clean(source.get("summary"), 240))
                            lines.append("         Limit: " + _clean(source.get("limit"), 220))
                            if source.get("url"):
                                lines.append("         Source: " + _clean(source.get("url"), 220))
                steps = _field(hypothesis, "steps", []) or []
                if steps:
                    lines.append("    Planned chain:")
                    lines.extend("      " + _step_label(step, step_index)
                                 for step_index, step in enumerate(steps, 1))
                    lines.append("    Reproducible chain validation (captured values are redacted):")
                    for step_index, step in enumerate(steps, 1):
                        observed = evidence[step_index - 1] if step_index <= len(evidence) else {}
                        result = ("passed" if isinstance(observed, dict) and observed.get("ok") is True
                                  else "failed" if isinstance(observed, dict) and observed.get("ok") is False
                                  else "not reached")
                        lines.append(f"      {step_index}. {result}: {_curl_command(step, target)}")
                        expectation = step.get("expect") if isinstance(step, dict) else None
                        if expectation:
                            lines.append(f"         Expected: {_clean(expectation, 220)}")
                elif not evidence:
                    lines.append("    No executable steps or validation observations were recorded.")
                if evidence:
                    lines.append("    Recorded validation:")
                    lines.extend("      " + _event_label(event, event_index)
                                 for event_index, event in enumerate(evidence, 1))
                oracle_evidence = _field(hypothesis, "oracle_evidence", []) or []
                for oracle_result in oracle_evidence:
                    if not isinstance(oracle_result, dict):
                        continue
                    attestation = oracle_result.get("attestation") or {}
                    verdict = ("MATCH" if oracle_result.get("matched") else
                               "NO CANDIDATE" if not oracle_result.get("candidate_available") else
                               "NO MATCH")
                    attestation_id = _clean(attestation.get("attestation_id", "unavailable"), 48)
                    canary_id = _clean(oracle_result.get("canary_id", "unknown"), 48)
                    signature = "valid signature" if oracle_result.get("signature_valid") else "signature unavailable"
                    lines.append(f"    Lab oracle: {verdict} | canary={canary_id} | "
                                 f"attestation={attestation_id} ({signature})")
                state = belief_state.get("hypotheses", {}).get(f"H-{index}", {})
                state_facts = {fact.get("predicate"): fact for fact in state.get("facts", [])
                               if isinstance(fact, dict)}
                shown = ("final_effect_assertion", "strong_final_effect_assertion",
                         "independent_corroboration", "seeded_lab_effect")
                lines.append("    Belief state (T/F/U, with provenance):")
                for predicate in shown:
                    fact = state_facts.get(predicate)
                    if not fact:
                        continue
                    provenance = fact.get("provenance") or []
                    source = provenance[0] if provenance and isinstance(provenance[0], dict) else {}
                    source_label = _clean(source.get("source", "unknown"), 40)
                    record = _clean(source.get("record_id", ""), 48)
                    field = _clean(source.get("field", ""), 48)
                    reference = ":".join(part for part in (source_label, record, field) if part)
                    lines.append(f"      {predicate}={str(fact.get('truth', 'unknown')).upper()}"
                                 + (f" [{reference}]" if reference else ""))
                grade_label = (f"Evidence grade: {assessment['grade']} — "
                               f"{assessment['verification_state']}")
                lines.append("    " + _bold(grade_label, color and assessment["grade"] in {"E0", "E2"}))
                requirements = assessment["review_requirements"]
                if requirements:
                    oracle_match = any(
                        isinstance(item, dict) and item.get("signature_valid") is True
                        and item.get("matched") is True for item in oracle_evidence
                    )
                    prefix = ("HTTP evidence grade still needs: " if oracle_match
                              else "Still unvalidated: ")
                    lines.append("    " + prefix + "; ".join(
                        _clean(item, 100) for item in requirements
                    ))
                    if oracle_match:
                        lines.append("    Seeded lab effect is verified separately from this HTTP evidence grade.")
                    if status == "confirmed" and not any(
                            isinstance(item, dict) and item.get("signature_valid") is True
                            and item.get("matched") is True for item in oracle_evidence):
                        lines.append("    " + _bold("Reported confirmed; not independently verified.", color))
        else:
            lines.append("  No chain hypotheses were proposed.")
            lines.append("  Chain result: no chain was proposed; standalone findings and their individual evidence grades remain reported above.")

        if hypotheses and not any(_field(item, "status", "") == "confirmed" for item in hypotheses):
            lines.append("  Chain result: no chain reached pipeline status confirmed; see the separate individual-finding grades above.")

        lines.extend(["", f"FINDING-FIRST ADVISORY PROPOSALS ({len(proposals)})"])
        for proposal in proposals:
            if not isinstance(proposal, dict):
                continue
            lines.append(f"  [{_clean(proposal.get('proposal_id'), 32)}] {_clean(proposal.get('claim'), 350)}")
            lines.append("    Supporting findings: " + ", ".join(
                _clean(item, 32) for item in proposal.get("supporting_finding_ids", [])))
            lines.append("    Relationship: " + _clean(proposal.get("relationship"), 350))
            for claim in proposal.get("claims", []):
                lines.append("    Claim: " + _clean(claim.get("text"), 350))
                lines.append("      Finding references: " + ", ".join(_clean(i, 40) for i in claim.get("finding_ids", [])))
                if claim.get("knowledge_ids"):
                    lines.append("      Background references: " + ", ".join(_clean(i, 40) for i in claim["knowledge_ids"]))
            if proposal.get("claim_citation_status") == "not_provided":
                lines.append("    Claim-level citations were not provided; proposal-level finding references are shown above.")
            for source in proposal.get("knowledge_sources", []):
                lines.append("    Background: " + _clean(source.get("id"), 32) + " " +
                             _clean(source.get("title"), 120) + " — " + _clean(source.get("url"), 240))
            if proposal.get("knowledge_status") == "no_match":
                lines.append("    Background: no matching knowledge record was retrieved.")
            elif proposal.get("knowledge_status") == "retrieved" and not proposal.get("knowledge_sources"):
                lines.append("    Background was retrieved but the proposal did not cite it.")
            for label, key in (("Assumptions", "assumptions"), ("Still unvalidated", "missing_evidence"),
                               ("Suggested review", "review_procedure")):
                for item in proposal.get(key, []):
                    lines.append(f"    {label}: {_clean(item, 280)}")
            lines.append("    Citation IDs are recorded; this advisory has no automated vulnerability validation.")
            planner_context = proposal.get("planner_context") or {}
            if planner_context.get("matching_plan_ids"):
                lines.append("    Planner finding-ID overlap: " + ", ".join(
                    _clean(item, 32) for item in planner_context["matching_plan_ids"]) +
                    "; overlap does not validate the relationship.")
            lines.append("    Review status: " + _clean(proposal.get("outcome", "advisory_only"), 40))
            lines.append("    Advisory only: no request was executed for this proposal.")

    lines.append("\nProposals and scanner observations are not proof of exploitability. "
                 "Missing findings or incomplete scans do not establish that the target is secure.")
    return "\n".join(lines)


def _hypothesis_details(hypothesis):
    if isinstance(hypothesis, dict):
        return hypothesis
    to_dict = getattr(hypothesis, "to_dict", None)
    return to_dict() if callable(to_dict) else {}


def _friendly_name(value):
    words = " ".join(part.casefold() for part in re.split(r"[_\s]+", str(value or "").strip()) if part)
    for pattern, replacement in ((r"\bsqli\b", "SQL injection"), (r"\bssrf\b", "SSRF"),
                                 (r"\bidor\b", "IDOR"), (r"\brce\b", "RCE"),
                                 (r"\bjwt\b", "JWT")):
        words = re.sub(pattern, replacement, words)
    return (words[:1].upper() + words[1:]) if words else "Unknown"


def _finding_title(finding):
    kind = str(finding.get("type") or "observation").casefold()
    known = {
        "credential_exposure": "Credential-like value found in a public resource",
        "token_leak": "Token-like value may be exposed",
        "ssrf": "Server-side request check",
        "access_control": "Access-control observation",
        "login_route": "Login route observed",
        "hidden_endpoint": "Unlisted route discovered",
        "discovered_endpoint": "Application route discovered",
        "parameter": "Input parameter discovered",
        "endpoint": "Application endpoint observed",
    }
    return known.get(kind, _friendly_name(kind))


def _step_result_summary(step, event, index):
    """Explain the recorded result without exposing response data or secrets."""
    if not isinstance(event, dict):
        return "Not run in this scan."
    status = event.get("status_code")
    status_text = f"HTTP {status}" if type(status) is int else "no HTTP status recorded"
    if event.get("confirmation_ok") is False:
        return f"Request completed with {status_text}, but the final-effect check failed."
    if event.get("ok") is not True:
        return f"The step did not pass. {status_text}."

    expect = step.get("expect") if isinstance(step, dict) and isinstance(step.get("expect"), dict) else {}
    if expect.get("body_differs_from_unauthenticated"):
        check_text = "the signed-in response differed from the signed-out baseline"
    elif isinstance(expect.get("json_equals"), dict) and expect["json_equals"]:
        fields = ", ".join(_clean(field, 48) for field in list(expect["json_equals"])[:3])
        check_text = f"the expected response field check passed for {fields}"
    elif isinstance(expect.get("json_has"), str):
        field = expect["json_has"].rsplit(".", 1)[-1]
        check_text = f"the response included the expected {_clean(field, 48)} field"
    elif expect.get("body_contains"):
        check_text = "the expected response marker was present"
    elif expect.get("body_regex"):
        check_text = "the expected response pattern was present"
    else:
        assertions = event.get("assertions") if isinstance(event.get("assertions"), list) else []
        passed = sum(isinstance(item, dict) and item.get("passed") is True for item in assertions)
        total = sum(isinstance(item, dict) for item in assertions)
        check_text = f"{passed} of {total} response checks passed" if total else "the step passed"
    confirmation = " The final-effect check also passed." if event.get("confirmation_ok") is True else ""
    return f"Passed with {status_text}; {check_text}.{confirmation}"


def _step_event_map(steps, evidence):
    """Match planned steps to responses, skipping inserted baseline observations."""
    events = [item if isinstance(item, dict) else {} for item in (evidence or [])]
    used = set()
    matched = []
    for index, step in enumerate(steps or []):
        method = str((step or {}).get("method", "GET")).upper()
        expected_route = _route((step or {}).get("path") or (step or {}).get("url"))
        candidates = []
        for event_index, event in enumerate(events):
            if event_index in used:
                continue
            event_method = str(event.get("method") or "").upper()
            event_route = _route(event.get("url"))
            if event_method == method and event_route == expected_route:
                candidates.append(event_index)
        confirmation_candidates = [event_index for event_index in candidates
                                   if type(events[event_index].get("confirmation_ok")) is bool
                                   or bool(events[event_index].get("confirmation_assertions"))]
        if confirmation_candidates:
            selected = confirmation_candidates[-1]
        elif index == len(steps or []) - 1 and candidates:
            selected = candidates[-1]
        elif candidates:
            selected = candidates[0]
        else:
            selected = None
        if selected is not None:
            used.add(selected)
            matched.append(events[selected])
        else:
            matched.append(None)
    return matched


def _simple_step_note(chain, step, index):
    """Use short, plain-language purpose labels for supported chain steps."""
    mass_assignment_steps = {
        1: "Create a test account and request an admin role",
        2: "Sign in with the new account and get its session token",
        3: "Use the session token to open protected user data",
    }
    if str(chain) == "mass_assignment_to_admin" and index in mass_assignment_steps:
        return mass_assignment_steps[index]
    return _clean((step or {}).get("note") or "Send the request and inspect the result.", 180)


def _compact_step_result(step, event, index, target):
    method = _clean((step or {}).get("method", "GET"), 12).upper()
    path = _route((step or {}).get("path") or (step or {}).get("url"))
    if isinstance(event, dict):
        method = _clean(event.get("method") or method, 12).upper()
        path = _route(event.get("url") or (step or {}).get("path") or (step or {}).get("url"))
        status_code = event.get("status_code")
        checks = event.get("assertions") if isinstance(event.get("assertions"), list) else []
        passed = sum(isinstance(item, dict) and item.get("passed") is True for item in checks)
        total = sum(isinstance(item, dict) for item in checks)
        if event.get("ok") is True:
            detail = f"returned HTTP {status_code}" if type(status_code) is int else "completed"
            expectation = (step or {}).get("expect") if isinstance((step or {}).get("expect"), dict) else {}
            field_checks = expectation.get("json_equals") if isinstance(expectation.get("json_equals"), dict) else {}
            checked_fields = [_clean(field, 64) for field in field_checks]
            if checked_fields:
                detail += " and response checks passed for " + ", ".join(checked_fields[:3])
            elif total:
                detail += f" and {passed} of {total} checks passed"
            else:
                detail += " and the step passed"
            return f"Step {index} passed: {method} {path} {detail}."
        if event.get("ok") is False:
            detail = f"returned HTTP {status_code}" if type(status_code) is int else "did not pass its checks"
            return f"Step {index} did not pass: {method} {path} {detail}."
        if event.get("error"):
            return f"Step {index} stopped: {_clean(event.get('error'), 100)}."
    return f"Step {index} was not reached: {method} {path}."


def _render_short_finding(finding, index, target, color):
    fid = _clean(finding.get("finding_id") or finding.get("id") or f"finding {index}", 32)
    grade = str(finding.get("evidence_grade") or "E0")
    evidence_label = {
        "E2": "independently corroborated",
        "E1": "strong single observation",
        "E0": "unconfirmed signal",
        "NA": "not assessed",
    }.get(grade, "unconfirmed signal")
    route = _route(finding.get("value"))
    title = _finding_title(finding)
    lines = ["  " + _bold(f"{title} — {evidence_label}", color),
             f"    Route: {route} (reference {fid})"]
    establishes = finding.get("what_this_establishes")
    unvalidated = finding.get("what_this_does_not_establish")
    if establishes:
        lines.append("    Observed: " + _clean(establishes, 220))
    if unvalidated:
        lines.append("    Still unknown: " + _clean(unvalidated, 220))
    steps = [step for step in (finding.get("validation_steps") or []) if isinstance(step, dict)]
    if steps:
        lines.append("    Reproduction check:")
        for step_index, step in enumerate(steps[:2], 1):
            lines.append(f"      {step_index}. {_clean(step.get('title', 'Repeat this check'), 100)}")
            lines.append(f"         {_curl_command(step, target)}")
            if step.get("expected"):
                lines.append("         Look for: " + _clean(step["expected"], 180))
    else:
        lines.append("    Reproduction: the scan did not save a safe replay command for this observation.")
    return lines


def _group_similar_signals(findings):
    """Collapse repeated scanner hits of the same credential-exposure pattern."""
    groups = {}
    for finding in sorted(findings, key=_finding_priority):
        key = ("credential_exposure" if finding.get("type") == "credential_exposure"
               else f"{finding.get('type')}:{_route(finding.get('value'))}")
        if key not in groups:
            groups[key] = [finding, 0]
        groups[key][1] += 1
    return list(groups.values())


def render_summary(finding_count, scanner_status, metrics, statuses, findings=None,
                   hypotheses=None, *, target=None, duration_seconds=None,
                   summary_only=False, guidance=False, belief_state=None,
                   planner_report=None, human_review_events=None, proposals=None,
                   validation_control_events=None, color=False, verbose=False,
                   report_file=None):
    """Render a beginner-friendly result by default, with an opt-in technical view."""
    if verbose:
        return _render_detailed_summary(
            finding_count, scanner_status, metrics, statuses, findings,
            hypotheses, target=target, duration_seconds=duration_seconds,
            summary_only=summary_only, guidance=guidance, belief_state=belief_state,
            planner_report=planner_report, human_review_events=human_review_events,
            validation_control_events=validation_control_events,
            proposals=proposals, color=color,
        )

    findings = [item for item in (findings or []) if isinstance(item, dict)]
    hypotheses = list(hypotheses or [])
    confirmed = [item for item in hypotheses if _field(item, "status", "") == "confirmed"]
    lines = ["", _bold("SCAN RESULT", color) + " — " + _target_label(target)]
    if metrics.get("validation_mode") == "automated":
        lines.append("Validation: automated scope preflight; no human review prompts")
    if duration_seconds is not None:
        lines.append(f"Run time: {max(0.0, float(duration_seconds)):.1f} seconds")
    lines.append(f"Scanner results: {len(scanner_status or {})} scanner(s); {finding_count} observations collected")
    lines.append(f"Findings recorded: {finding_count}")

    from validation.evidence import evidence_assessment
    evidence_counts = Counter(item.get("evidence_grade", "E0") for item in findings)
    verified_findings = [item for item in findings if item.get("evidence_grade") == "E2"]
    strong_findings = [item for item in findings if str(item.get("evidence_grade") or "E0") == "E1"]
    signals = [item for item in findings if str(item.get("evidence_grade") or "E0") == "E0"
               and _is_actionable_finding(item)]

    if confirmed:
        lines.extend(["", _bold("*** CONFIRMED CHAIN(S) ***", color)])
        lines.append(f"The tool marked {len(confirmed)} chain(s) confirmed in this run.")
        if summary_only:
            lines.append("Detailed chain steps were omitted by --summary-only.")
        else:
            for index, hypothesis in enumerate(confirmed[:5], 1):
                chain = _field(hypothesis, "chain_type", "unknown")
                grade = evidence_assessment(
                    _field(hypothesis, "evidence", []) or [],
                    status=_field(hypothesis, "status"),
                )["grade"]
                lines.append("  " + _bold(f"{index}. {_friendly_name(chain)}", color))
                if grade == "E2":
                    lines.append("     Evidence was independently corroborated.")
                elif grade == "E1":
                    lines.append("     A strong final-effect check passed once; independent corroboration is still missing.")
                else:
                    lines.append(f"     Evidence review is still needed (grade {grade}).")
                presentation = chain_presentation(str(chain))
                lines.append("     " + _bold("*** HOW THE VULNERABILITIES CONNECT ***", color))
                lines.append("     " + _bold(presentation["summary"], color))
                lines.append("     " + _bold("Confirmation check: ", color)
                             + presentation["confirmation"])
                steps = _field(hypothesis, "steps", []) or []
                evidence = _field(hypothesis, "evidence", []) or []
                step_events = _step_event_map(steps, evidence)
                lines.append("     " + _bold("*** STEP-BY-STEP REPRODUCTION ***", color))
                commands = []
                for step_index, step in enumerate(steps, 1):
                    event = step_events[step_index - 1] if step_index <= len(step_events) else None
                    note = _simple_step_note(chain, step, step_index)
                    lines.append("       " + _bold(f"STEP {step_index} — {note}", color))
                    command = _curl_command(step, target)
                    commands.append(command)
                    lines.append("         Run: " + command)
                    lines.append("         Observed: " + _step_result_summary(step, event, step_index))
                    if step_index == len(steps):
                        step_route = _route((step or {}).get("path") or (step or {}).get("url"))
                        baseline = next((item for item in evidence
                                         if isinstance(item, dict)
                                         and item.get("independent_observation") is True
                                         and _route(item.get("url")) == step_route
                                         and type(item.get("status_code")) is int), None)
                        if baseline:
                            lines.append("         Comparison baseline: signed-out request returned "
                                         f"HTTP {baseline['status_code']}.")
                if any("<AUTHORIZED_TEST_VALUE>" in command for command in commands):
                    lines.append("     Reproduction note: replace redacted test values locally and reuse the same test password at sign-in.")
                if any("<CAPTURED_SESSION>" in command for command in commands):
                    lines.append("     Reproduction note: use the session or token from the sign-in step in the later authenticated request.")
                if str(chain) == "multi_session_idor_read":
                    lines.append("     Reproduction note: use two different fresh accounts. Keep the first account's session and object ID for its owner-read check, then use the second account's session for the final request. Replace the displayed placeholders locally.")
                if any("email" in command.casefold() or "username" in command.casefold() for command in commands):
                    lines.append("     If the shown test account is already registered, use a fresh test account identifier in the creation and sign-in steps.")
            if len(confirmed) > 5:
                lines.append(f"  Plus {len(confirmed) - 5} more confirmed chain(s).")
    else:
        lines.extend(["", _bold("*** NO CHAINS CONFIRMED ***", color)])
        lines.append(f"The run checked {len(hypotheses)} chain idea(s). None passed every required check.")

        if not summary_only:
            partials = []
            for hypothesis in hypotheses:
                details = _hypothesis_details(hypothesis)
                evidence = _field(hypothesis, "evidence", []) or []
                if any(isinstance(event, dict) and event.get("ok") is True for event in evidence):
                    partials.append((hypothesis, details, evidence))
            if partials:
                lines.extend(["", _bold("PARTIAL RESULTS — useful progress, chain still unconfirmed", color)])
                for hypothesis, details, evidence in partials[:3]:
                    chain = _field(hypothesis, "chain_type", "unknown")
                    lines.append("  " + _bold(_friendly_name(chain), color))
                    steps = _field(hypothesis, "steps", []) or []
                    for step_index, event in enumerate(evidence[:4], 1):
                        step = steps[step_index - 1] if step_index <= len(steps) else {}
                        lines.append("    " + _compact_step_result(step, event, step_index, target))
                    review = (details.get("validation_control") or details.get("human_review")
                              if isinstance(details, dict) else {})
                    if isinstance(review, dict) and review.get("status") == "held_automated":
                        lines.append("    Remaining checks were held by automated scope preflight.")
                    elif isinstance(review, dict) and review.get("status") == "deferred":
                        lines.append("    The remaining check was deferred during review.")
                    elif len(evidence) < len(steps):
                        lines.append("    Remaining planned checks were not run")
                        for next_index, next_step in enumerate(steps[len(evidence):], len(evidence) + 1):
                            lines.append(f"      {next_index}. {_step_label(next_step, next_index)}")
                    lines.append("    This shows an intermediate result. It does not prove the complete chain.")

        lines.extend(["", _bold("INDIVIDUAL FINDINGS", color)])
        if summary_only:
            lines.append(f"Individually corroborated: {len(verified_findings)}; strong observations: {len(strong_findings)}; unconfirmed leads: {len(signals)}; not assessed: {evidence_counts.get('NA', 0)}.")
        else:
            if verified_findings:
                lines.append(f"{len(verified_findings)} individual finding(s) were independently corroborated.")
                for index, finding in enumerate(sorted(verified_findings, key=_finding_priority)[:3], 1):
                    lines.extend(_render_short_finding(finding, index, target, color))
            else:
                lines.append("No standalone vulnerability was independently confirmed by the recorded evidence.")
            possible = sorted(strong_findings + signals, key=_finding_priority)
            if possible:
                examples = _group_similar_signals(possible)
                lines.append(f"Possible leads ({len(possible)} unconfirmed observations across {len(examples)} type(s)):")
                for index, (finding, group_count) in enumerate(examples[:3], 1):
                    lines.extend(_render_short_finding(finding, index, target, color))
                    if group_count > 1:
                        lines.append(f"    The same signal appeared on {group_count} resources; one example is shown.")
                if len(examples) > 3:
                    lines.append(f"  Plus {len(examples) - 3} lower-priority finding type(s).")
            if not verified_findings and not possible:
                lines.append("The scan recorded routes and scanner observations, but no individual bug met the evidence threshold.")
            not_assessed = evidence_counts.get("NA", 0)
            if not_assessed:
                lines.append(f"{not_assessed} observation(s) could not be checked because a usable response was unavailable.")

    scanner_problems = [(name, state) for name, state in sorted((scanner_status or {}).items())
                        if str(state).casefold() not in {"completed", "complete", "success", "ok"}]
    if scanner_problems:
        scanner_state_labels = {
            "empty": "returned no findings",
            "timed_out": "timed out",
            "unavailable": "unavailable",
            "failed": "failed",
            "disabled": "not selected",
            "not_run": "not run",
        }
        lines.append("Scanner limits: " + ", ".join(
            f"{_clean(name, 24)} {scanner_state_labels.get(str(state).casefold(), _clean(state, 32))}"
            for name, state in scanner_problems[:5]))
    lines.append("A result not confirmed in this run does not mean the target is safe.")
    if report_file:
        lines.append("Full technical evidence: " + _clean(report_file, 240))
    elif not summary_only:
        lines.append("Use --verbose-report for the full technical terminal output.")
    return "\n".join(lines)
