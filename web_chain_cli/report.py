"""Render a saved live-pipeline JSON report as an analyst-facing Markdown report."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit
from normalize.interpretation import (
    FINDING_CLASSES,
    annotate_findings,
    hypothesis_outcome,
    promote_partial_findings,
)


def _finding_id(index: int, finding: dict) -> str:
    return str(finding.get("id") or finding.get("finding_id") or f"F{index}")


def _chain_role(finding: dict) -> str:
    primary = str(finding.get("primary_class", "")).lower()
    if primary == "authz":
        return "goal"
    if primary in {"authn", "injection", "exposure"}:
        return "start"
    if primary in {"session", "configuration", "client_policy"}:
        return "amplifier"
    kind = str(finding.get("type", "")).lower()
    value = str(finding.get("value", "")).lower()
    if kind in {"authz", "access_control"} or any(x in value for x in ("/admin", "/secret", "/vault")):
        return "goal"
    if kind in {"token_leak", "injection", "authn"} or any(x in value for x in ("/login", "/signup", "/auth")):
        return "start"
    if kind == "configuration":
        return "amplifier" if any(x in value for x in ("cors", "header", "policy")) else "none"
    if kind in {"endpoint", "hidden_endpoint"}:
        return "start" if any(x in value for x in ("/login", "/signup")) else "none"
    return "none"


def _short(value, limit=240):
    text = "" if value is None else str(value).replace("\n", " ").strip()
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _status_line(hypothesis: dict) -> str:
    status = str(hypothesis.get("status") or "pending").upper()
    source = hypothesis.get("source", "unknown")
    confidence = hypothesis.get("confidence")
    confidence_text = f", confidence {float(confidence):.2f}" if isinstance(confidence, (int, float)) else ""
    return f"{status} (source: {source}{confidence_text})"


def _failure_analysis(hypothesis: dict) -> dict | None:
    evidence = hypothesis.get("evidence") or []
    for index, item in enumerate(evidence, 1):
        if item.get("ok") is False or item.get("error"):
            return {
                "step_index": index,
                "assertion": item.get("reason") or item.get("error") or "step failed",
                "expected": (hypothesis.get("steps") or [{}])[index - 1].get("expect") if index <= len(hypothesis.get("steps") or []) else None,
                "actual": item.get("status_code") if item.get("status_code") is not None else item.get("reason"),
                "response_status": item.get("status_code"),
                "response_body_excerpt": _short(item.get("body_preview"), 300),
            }
    return None


def _next_steps(findings: list[dict], hypotheses: list[dict], target: str) -> list[str]:
    steps = []
    failed = {h.get("chain_type") for h in hypotheses if h.get("status") == "failed"}
    open_families = [h.get("chain_type") for h in hypotheses if h.get("status") in {"inconclusive", "suspected"}]
    discovered = [f for f in findings if str(f.get("type", "")).lower() == "discovered_endpoint"]
    finding_text = json.dumps(findings, sort_keys=True).lower()
    failed_text = " ".join(str(x) for x in failed if x)
    has_auth_boundary = any(token in finding_text for token in ("/login", "/signup", "authentication", "authn"))
    has_goal = any(str(f.get("type", "")).lower() in {"authz", "access_control", "data_flow"}
                   for f in findings)
    if "php/" in finding_text or "php" in finding_text and "x-powered-by" in finding_text:
        technology = "PHP/Apache"
    elif "express" in finding_text or "node.js" in finding_text or "node" in finding_text:
        technology = "Express/Node"
    else:
        technology = None
    if failed:
        steps.append("Failed families are unsupported by their observed assertions, not confirmed vulnerabilities: "
                     + ", ".join(sorted(str(x) for x in failed if x)) + ".")
    if open_families:
        steps.append("Still-plausible families require a human-selected, authorized test matching the observed endpoint and response shape: "
                     + ", ".join(str(x) for x in open_families if x) + ".")
    if technology:
        steps.append(f"Observed technology is consistent with {technology}; deprioritize PHP-specific families unless new evidence supports them.")
    if "sqli_auth_bypass" in failed_text or "sqli" in failed_text:
        steps.append("After a failed SQL-style login bypass, inspect the observed stack and authorized input handling for a non-SQL alternative such as NoSQL injection; do not assume either class without response evidence.")
    if has_auth_boundary:
        steps.append("The discovered login/signup boundary marks an authentication surface. Inspect the authenticated landing page and ownership checks for session handling or authorization/IDOR evidence before proposing a chain.")
    if has_auth_boundary and not has_goal:
        steps.append("No goal-class finding was recorded. Treat any post-authentication resource as undiscovered evidence: obtain it through authorized browsing or a broader, rate-limited discovery pass before assessing access control.")
    if discovered:
        steps.append(
            f"Response-driven discovery recorded {len(discovered)} same-origin endpoint reference(s). "
            "A bounded retry may use only an untried read-only route with a compatible method; "
            "any remaining route is evidence for separate authorized review, not a confirmed vulnerability."
        )
    if not hypotheses:
        steps.append("No chain family matched the recorded findings. Collect a more detailed authorized scanner export or browser evidence before proposing another chain.")
    if not steps:
        steps.append("Collect a more detailed authorized scanner export or browser evidence before proposing another chain.")
    return steps


def render(data: dict) -> str:
    target = data.get("target", "unknown target")
    hypotheses = data.get("hypotheses_proposed") or []
    metrics = data.get("metrics") or {}
    # Older JSON reports predate the interpretation fields.  Enrich them at
    # render time so historical runs get the same analyst-facing output while
    # retaining their original evidence and IDs.
    findings = promote_partial_findings(
        annotate_findings(data.get("findings") or []), hypotheses,
    )
    partial_count = int(metrics.get("partial_chains", 0) or 0)
    if not partial_count:
        partial_count = sum(1 for item in hypotheses if hypothesis_outcome(item) == "partial")
    partial_findings = [f for f in findings if f.get("evidence_status") == "partial" or f.get("type") == "partial_finding"]
    lines = [f"# Analysis Report — {target}", "", "## Summary", "",
             f"- Findings detected: {len(findings)}",
             f"- Hypotheses proposed: {len(hypotheses)}",
             f"- Confirmed chains: {len(data.get('chains_confirmed') or [])}",
             f"- Partial chain results: {partial_count}",
             f"- Partial findings promoted: {len(partial_findings)}",
             f"- Scanner completion: {metrics.get('scanner_completion', data.get('scanner_status', 'unknown'))}"]
    if hypotheses and all(h.get("source") == "fallback" for h in hypotheses):
        lines.append("- Reasoning source: curated fallback library; no model-backed hypothesis was available for this run")
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings were recorded.")
    for index, finding in enumerate(findings, 1):
        fid = _finding_id(index, finding)
        role = _chain_role(finding)
        interpretation = finding.get("interpretation") if isinstance(finding.get("interpretation"), dict) else finding
        primary_class = interpretation.get("primary_class") or finding.get("primary_class") or "unclassified"
        candidate_families = interpretation.get("candidate_families") or finding.get("candidate_families") or []
        suggested_tests = interpretation.get("suggested_manual_tests") or finding.get("suggested_manual_tests") or []
        lines += [f"### {fid}: {finding.get('type', 'unknown')} ({role})",
                  f"- Asset/value: `{_short(finding.get('value'), 180)}`",
                  f"- Source: `{finding.get('source', 'unknown')}`",
                  f"- Primary class: `{primary_class}`",
                  f"- Detail: {_short(finding.get('detail') or finding.get('response_context') or 'not recorded')}",
                  f"- What this establishes: {_short(interpretation.get('what_this_establishes') or 'the recorded observation')}",
                  f"- What it does not establish: {_short(interpretation.get('what_this_does_not_establish') or 'a working exploit chain or final impact')}"]
        if candidate_families:
            lines.append(f"- Related families: {', '.join(f'`{family}`' for family in candidate_families)}")
        if suggested_tests:
            lines.append("- Suggested manual tests:")
            lines.extend(f"  - {_short(test, 220)}" for test in suggested_tests)
        lines.append("")
    lines += ["## Coverage", ""]
    class_counts = metrics.get("finding_class_counts") or {
        class_name: sum(1 for finding in findings if finding.get("primary_class") == class_name)
        for class_name in FINDING_CLASSES
    }
    if class_counts:
        lines.append("- Finding classes: " + ", ".join(f"`{key}`={value}" for key, value in class_counts.items() if value))
    gaps = metrics.get("coverage_gaps") or [name for name, count in class_counts.items() if not count]
    lines.append("- Coverage gaps: " + (", ".join(f"`{item}`" for item in gaps) if gaps else "none recorded"))
    if partial_findings:
        lines.append("- Partial effects are observations, not confirmed chains; review their suggested tests before any further authorized action.")
    lines.append("")
    lines += ["## Hypotheses attempted", ""]
    if not hypotheses:
        lines.append("No hypotheses were proposed.")
    for index, hypothesis in enumerate(hypotheses, 1):
        outcome = hypothesis.get("outcome")
        outcome_text = f", outcome {outcome}" if outcome else ""
        lines += [f"### H{index}: {hypothesis.get('chain_type', 'unknown')} — {_status_line(hypothesis)}{outcome_text}",
                  f"- Reasoning: {_short(hypothesis.get('reasoning'), 500)}"]
        evidence = hypothesis.get("evidence") or []
        steps = hypothesis.get("steps") or []
        if steps:
            lines.append("- Steps:")
            for step_index, step in enumerate(steps, 1):
                observed = evidence[step_index - 1] if step_index <= len(evidence) else {}
                result = "passed" if observed.get("ok") is True else "failed" if observed.get("ok") is False else "not reached"
                lines.append(f"  {step_index}. `{step.get('method', 'GET')} {step.get('path', '/')}` — {result}; expected `{_short(step.get('expect'), 180)}`")
                if observed.get("status_code") is not None:
                    lines.append(f"     observed HTTP {observed['status_code']}; {_short(observed.get('reason'), 220)}")
                location = (observed.get("headers") or {}).get("Location") or (observed.get("headers") or {}).get("location")
                if location:
                    lines.append(f"     redirect Location: `{_short(location, 180)}`")
        failure = _failure_analysis(hypothesis)
        if failure:
            lines += [f"- Failure analysis: step {failure['step_index']}; assertion `{_short(failure['assertion'], 220)}`; actual `{_short(failure['actual'], 160)}`"]
            if failure["response_body_excerpt"]:
                lines.append(f"- Response excerpt: `{failure['response_body_excerpt']}`")
        lines.append("")
    lines += ["## What the run suggests", ""]
    for item in _next_steps(findings, hypotheses, target):
        lines.append(f"- {item}")
    lines += ["", "## Limits", "", "This report organizes recorded observations; it does not add evidence, prove a chain, or replace human review.", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="exploit-chain report", description=__doc__)
    parser.add_argument("input", type=Path, help="saved JSON run report")
    parser.add_argument("-o", "--output", type=Path, required=True, help="new Markdown report")
    args = parser.parse_args(argv)
    data = json.loads(args.input.read_text(encoding="utf-8"))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        handle.write(render(data))
        handle.write("\n")
    print(json.dumps({"status": "written", "output": str(args.output)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
