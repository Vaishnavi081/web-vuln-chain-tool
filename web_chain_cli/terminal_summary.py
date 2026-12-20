"""CLI presentation of scan observations and validation limits.

This module only formats recorded data. It does not make requests or upgrade
the pipeline's validation status.
"""
from collections import Counter
import json
import re
import shlex
from urllib.parse import parse_qsl, unquote, urlsplit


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
            names = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        except ValueError:
            names = []
        if not names:
            names = [part.split("=", 1)[0] for part in parsed.query.split("&") if part]
        if names:
            path += "?" + "&".join(f"{name}=BENIGN_CANARY" for name in names if name)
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
        if isinstance(body, (dict, list)):
            if not any(str(key).casefold() == "content-type" for key in headers):
                parts.extend(["-H", shlex.quote("Content-Type: application/json")])
            parts.extend(["--data", shlex.quote(json.dumps(body, sort_keys=True))])
        else:
            parts.extend(["--data", shlex.quote(str(body))])
    return " ".join(parts)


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


def render_summary(finding_count, scanner_status, metrics, statuses, findings=None,
                   hypotheses=None, *, target=None, duration_seconds=None,
                   summary_only=False, guidance=False, belief_state=None,
                   planner_report=None, color=False):
    """Render a readable, evidence-bounded CLI summary.

    ``summary_only`` omits per-finding and per-hypothesis detail while keeping
    aggregate coverage, outcomes and evidence grades on screen.
    """
    findings = findings or []
    hypotheses = hypotheses or []
    outcomes = Counter(statuses)
    lines = ["", "SCAN RESULT — " + _target_label(target)]
    if duration_seconds is not None:
        lines.append(f"Duration: {max(0.0, float(duration_seconds)):.1f}s")
    lines.append("Scanners: " + (", ".join(
        f"{_clean(name, 24)}={_clean(status, 24)}"
        for name, status in sorted((scanner_status or {}).items())
    ) or "status unavailable"))
    lines.append(f"Scanner completion: {metrics.get('scanner_completion', 'unknown')}")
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
        budget = scope.get("python_http_request_budget")
        used = scope.get("python_http_requests", 0)
        python_requests = f"{used}/{budget}" if budget is not None else f"{used}/unlimited"
        rates = scope.get("scanner_requests_per_second") or {}
        rate_text = ", ".join(f"{_clean(name, 16)}={rate}/s"
                               for name, rate in sorted(rates.items())) or "tool defaults"
        scanner_allowlist = scope.get("allowed_scanners", "all selected")
        if isinstance(scanner_allowlist, list):
            scanner_allowlist = ",".join(scanner_allowlist) or "none"
        python_rate = scope.get("python_requests_per_second")
        python_rate_text = f" at {python_rate:g}/s" if type(python_rate) in (float, int) else ""
        switch = ("active" if scope.get("kill_switch_active") else
                  "armed" if scope.get("kill_switch_enabled") else "off")
        lines.append(
            f"Scope controls: origins={scope.get('allowed_origin_count', 0)}; "
            f"denied paths={scope.get('denied_path_count', 0)}; scanners={_clean(scanner_allowlist, 80)}; "
            f"Python requests {python_requests}{python_rate_text}; scanner rates {rate_text}; "
            f"audit {'on' if scope.get('audit_log_enabled') else 'off'}; kill switch {switch}"
        )
        lines.append("Scope accounting: Python request budget excludes scanner subprocess requests; "
                     "scanner rate caps are passed to each scanner CLI; audit records scanner stages, "
                     "not child-tool request details.")

    classes = metrics.get("finding_class_counts") or {}
    nonzero = [f"{_clean(name, 32)}={count}" for name, count in sorted(classes.items()) if count]
    lines.append(f"Findings recorded: {finding_count}")
    lines.append("Finding classes: " + (", ".join(nonzero) or "none recorded"))
    gaps = metrics.get("coverage_gaps") or []
    lines.append("Coverage gaps: " + (", ".join(_clean(gap, 40) for gap in gaps)
                                      or "none recorded"))
    if gaps:
        lines.append("Gaps mean no finding or mapped hypothesis was recorded for those classes; they are unknowns.")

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
        lines.append("Validation limits: no callback oracle, negative controls, or per-hypothesis approval.")
    else:
        lines.append("A pipeline status of confirmed is not independent verification unless the grade is E2.")
        lines.append("Validation limits: no lab/callback oracle, negative controls, or per-hypothesis approval; "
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
                context = finding.get("response_context")
                code = context.get("status") if isinstance(context, dict) else None
                if type(code) is int and 100 <= code <= 599:
                    lines.append(f"    Recorded response: HTTP {code}; this is observation metadata, not proof of impact.")
                if finding.get("evidence_status"):
                    lines.append("    Finding evidence status: " + _clean(finding["evidence_status"], 48))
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
            lines.append("  Chain result: no chain was proposed from the recorded evidence; review and validate each individual finding above.")

        if hypotheses and not any(_field(item, "status", "") == "confirmed" for item in hypotheses):
            lines.append("  Chain result: no chain reached pipeline status confirmed; individual findings remain separate observations and must be validated with their recipes.")

    lines.append("\nProposals and scanner observations are not proof of exploitability. "
                 "Missing findings or incomplete scans do not establish that the target is secure.")
    return "\n".join(lines)
