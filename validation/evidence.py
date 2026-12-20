"""Deterministic, content-minimal evidence grading for recorded observations.

This module never sends requests and never upgrades a hypothesis.  It makes
the limits of the evidence explicit for reports and review tooling.
"""
from __future__ import annotations

import re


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
    if name in {"body_contains", "json_equals"}:
        return "strong" if _specific(expected) else "medium"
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


def sanitize_assertions(records: list[dict]) -> list[dict]:
    """Return report-safe assertion metadata without response bodies or URLs."""
    output = []
    for item in records:
        if not isinstance(item, dict):
            continue
        output.append({key: item[key] for key in
                       ("name", "passed", "strength", "scope", "event_index") if key in item})
    return output
