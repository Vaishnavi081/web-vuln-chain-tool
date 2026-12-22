"""Deterministic, content-minimal evidence grading for recorded observations.

This module never sends requests and never upgrades a hypothesis.  It makes
the limits of the evidence explicit for reports and review tooling.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit


def _specific(value) -> bool:
    text = str(value or "")
    lowered = text.casefold()
    # A generic word appearing inside a sentence is not a strong marker.
    # Long values remain specific enough for generated canaries and flags;
    # short vocabulary is accepted only as a standalone token.
    return (len(text) >= 8
            or lowered in {"canary", "marker", "token", "secret", "admin"}
            or bool(re.fullmatch(r"(?:canary|marker|token|secret|admin)[_-]?[a-z0-9]{3,}", lowered)))


def assertion_strength(name: str, expected=None) -> str:
    """Classify an assertion by specificity, without judging its truth."""
    name = str(name)
    if name in {"status", "status_in", "header_has", "header_matches"}:
        return "weak"
    if name in {"body_contains", "json_equals", "json_not_equals"}:
        return "strong" if _specific(expected) else "medium"
    if name == "json_array_contains":
        return ("strong" if isinstance(expected, dict)
                and isinstance(expected.get("path"), str) and expected["path"]
                and isinstance(expected.get("match"), dict) and bool(expected["match"])
                and all(isinstance(key, str) and key and value is not None
                        for key, value in expected["match"].items())
                else "medium")
    if name == "body_regex":
        return "strong" if _specific(expected) else "medium"
    if name == "body_differs_from":
        # A response-to-response comparison is structural and independent of
        # application wording. It remains an observation until corroborated.
        return "strong" if isinstance(expected, dict) and expected.get("step") else "medium"
    if name == "body_differs_from_unauthenticated":
        # Same-resource comparison across an unauthenticated/authenticated
        # session boundary is the stronger structural authentication signal.
        return "strong" if expected is True or isinstance(expected, dict) else "medium"
    if name in {"json_has", "body_does_not_contain", "header_does_not_contain"}:
        return "medium"
    return "weak"


def _passed(value) -> bool:
    return type(value) is bool and value


def has_partial_evidence(events: list[dict]) -> bool:
    """Require a useful intermediate observation before labeling a chain partial.

    A successful status-only request to a static asset is reachability, not a
    meaningful intermediate effect for the security workflow.
    """
    static_suffixes = {
        ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
        ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot",
    }
    meaningful_static_assertions = {
        "body_contains", "body_regex", "json_has", "json_equals", "json_array_contains",
        "body_differs_from", "body_differs_from_unauthenticated", "header_has",
    }
    for event in (events if isinstance(events, list) else []):
        if (not isinstance(event, dict) or event.get("ok") is not True
                or event.get("baseline") or event.get("error")):
            continue
        try:
            path = urlsplit(str(event.get("url") or "")).path.casefold()
        except ValueError:
            path = ""
        static_asset = any(path.endswith(suffix) for suffix in static_suffixes)
        headers = event.get("headers")
        if isinstance(headers, dict):
            content_type = next((str(value).casefold() for key, value in headers.items()
                                 if str(key).casefold() == "content-type"), "")
            static_asset = static_asset or any(marker in content_type for marker in (
                "javascript", "text/css", "image/", "font/",
            ))
        if not static_asset:
            return True
        raw_assertions = event.get("assertions")
        assertions = raw_assertions if isinstance(raw_assertions, list) else []
        assertions = [item for item in assertions if isinstance(item, dict)]
        if any(item.get("passed") is True and item.get("name") in meaningful_static_assertions
               for item in assertions):
            return True
    return False


def evidence_assessment(events: list[dict], *, status: str | None = None) -> dict:
    """Return a conservative grade and missing-evidence review flags.

    E0: no strong, specific passing assertion is recorded.
    E1: at least one strong successful assertion, one observation only.
    E2: a strong final-effect assertion plus a distinct successful independent observation.
    """
    events = events if isinstance(events, list) else []
    records = []
    for event_index, event in enumerate(events, 1):
        if not isinstance(event, dict):
            continue
        for field in ("assertions", "confirmation_assertions"):
            items = event.get(field)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        records.append({**item, "event_index": event_index,
                                        "scope": "confirmation"
                                        if field == "confirmation_assertions" else "step"})
        if event.get("confirmation_ok") is True and not event.get("confirmation_assertions"):
            # Older records omitted the confirmation rule. A bare boolean
            # cannot establish assertion specificity, so it is not strong.
            records.append({"name": "legacy_confirmation", "passed": True,
                            "strength": "weak", "event_index": event_index})
    passed = [item for item in records if _passed(item.get("passed"))]
    strong = [item for item in passed if item.get("strength") == "strong"]
    confirmation_indices = [
        index for index, event in enumerate(events, 1)
        if isinstance(event, dict) and type(event.get("confirmation_ok")) is bool
    ]
    last_confirmation_index = max(confirmation_indices, default=None)
    strong_final = [item for item in strong
                    if item.get("scope") == "confirmation"
                    and item.get("event_index") == last_confirmation_index]
    final_event = (events[last_confirmation_index - 1]
                   if last_confirmation_index is not None else {})
    final_event_ok = (
        isinstance(final_event, dict)
        and final_event.get("ok") is True
        and type(final_event.get("status_code")) is int
        and 100 <= final_event["status_code"] < 500
        and final_event["status_code"] != 429
        and not final_event.get("error")
    )
    final_event_indices = {last_confirmation_index} if strong_final and final_event_ok else set()
    corroborated = any(
        (event.get("corroborated") is True or event.get("independent_observation") is True)
        and type(event.get("status_code")) is int
        and 100 <= event["status_code"] < 500
        and event["status_code"] != 429
        and event.get("ok") is True
        and not event.get("error")
        and event_index not in final_event_indices
        for event_index, event in enumerate(events, 1) if isinstance(event, dict)
    )
    if strong_final and final_event_ok and corroborated:
        grade = "E2"
    elif strong:
        grade = "E1"
    else:
        grade = "E0"
    verification_state = {"E0": "unsubstantiated", "E1": "observed", "E2": "verified"}[grade]
    requirements = []
    if not passed:
        requirements.append("a passing assertion")
    if passed and not strong:
        requirements.append("a strong, specific assertion")
    if strong and not strong_final:
        requirements.append("a strong final-effect assertion")
    if strong and not corroborated:
        requirements.append("an independent corroborating observation")
    if strong_final and not final_event_ok:
        requirements.append("a successful final-effect response")
    # A transport-only inconclusive run is not an E0 negative result.  E0 means
    # the probe ran and lacked a strong assertion; no HTTP response means the
    # hypothesis was not assessable at all.  If some responses exist, preserve
    # their E0/E1/E2 grade but disclose that the run was interrupted.
    transport_only = (
        str(status or "").casefold() == "inconclusive"
        and any(isinstance(event, dict) and event.get("error") == "transport" for event in events)
        and not any(
            isinstance(event, dict)
            and type(event.get("status_code")) is int
            and 100 <= event["status_code"] <= 599
            for event in events
        )
    )
    interrupted = (
        str(status or "").casefold() == "inconclusive"
        and any(isinstance(event, dict) and event.get("error") == "transport" for event in events)
    )
    if transport_only:
        grade = "NA"
        verification_state = "not_assessable"
        requirements = ["a live target response; validation was interrupted by a transport failure"]
    elif interrupted:
        verification_state = "inconclusive_network"
        requirements.append("target availability for a complete validation run")
    return {
        "grade": grade,
        "assertion_count": len(records),
        "passed_assertions": len(passed),
        "strong_assertions": len(strong),
        "corroborated": corroborated,
        "verification_state": verification_state,
        "review_requirements": requirements,
        "assertions": records,
    }


def finding_evidence_assessment(finding: dict) -> dict:
    """Grade evidence attached to one finding, never borrowing chain evidence.

    A signed Nuclei template match with an explicit CWE and non-informational
    severity counts as one specific scanner assertion (E1). It remains
    uncorroborated. Reachability and ordinary scanner observations stay E0;
    pure route-discovery records are not applicable. Individual validator
    observations may be supplied in ``individual_evidence`` and are graded by
    the same E0-E2 rules as hypothesis evidence.
    """
    finding = finding if isinstance(finding, dict) else {}
    discovery_types = {"endpoint", "hidden_endpoint", "discovered_endpoint",
                       "declared_endpoint", "spa_fallback_group"}
    if finding.get("type") in discovery_types and finding.get("source") in {
            "ffuf", "katana", "katana_html", "katana_js_route", "profile"}:
        return {
            "grade": "NA", "verification_state": "not_applicable_discovery",
            "review_requirements": [], "assertions": [],
        }

    events = finding.get("individual_evidence")
    if not isinstance(events, list):
        events = []
    if not events:
        context = finding.get("response_context") or {}
        severity = str(finding.get("severity") or "info").casefold()
        cwe_ids = finding.get("cwe_ids") or []
        if (finding.get("source") == "nuclei"
                and isinstance(context, dict)
                and context.get("matcher_status") is True
                and isinstance(cwe_ids, list) and any(str(item).upper().startswith("CWE-") for item in cwe_ids)
                and severity in {"low", "medium", "high", "critical"}):
            events = [{
                "ok": True,
                "status_code": context.get("status"),
                "assertions": [{
                    "name": "nuclei_template_match",
                    "passed": True,
                    "strength": "strong",
                }],
            }]
    assessment = evidence_assessment(events)
    return {
        "grade": assessment["grade"],
        "verification_state": assessment["verification_state"],
        "review_requirements": assessment["review_requirements"],
        "assertions": assessment["assertions"],
    }


def sanitize_assertions(records: list[dict]) -> list[dict]:
    """Return report-safe assertion metadata without response bodies or URLs."""
    output = []
    for item in records:
        if not isinstance(item, dict):
            continue
        output.append({key: item[key] for key in
                       ("name", "passed", "strength", "scope", "event_index") if key in item})
    return output
