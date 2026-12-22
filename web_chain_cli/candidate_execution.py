"""Bridge reviewed search candidates into the existing hypothesis validator."""

from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import sys
from urllib.parse import urljoin, urlsplit

from reasoning.hypothesis import Hypothesis
from config.scope import ScopeContract, ScopeViolation
from validation.evidence import evidence_assessment
from validation.validator import validate_hypothesis
from web_chain_cli.linked_observation import build_linked_chain_observation, response_json_paths
from web_chain_cli.live_review import _safe_step, approve_validation_step, review_hypotheses
from web_chain_cli.candidate_tests import REVIEW_TIER_POLICY_VERSION


_FRESH_CREDENTIAL_PLACEHOLDER = re.compile(
    r"\{\{fresh_(email|password):(owner|actor|other)\}\}"
)
_FRESH_MESSAGE_PLACEHOLDER = re.compile(r"\{\{fresh_message:review\}\}")


def candidate_to_hypothesis(candidate: dict) -> Hypothesis:
    """Translate one candidate recipe to the validator's Hypothesis shape.

    Credential placeholders stay symbolic until the runner prepares an
    eligible Tier A recipe or a reviewer handles the candidate manually.
    """
    if not isinstance(candidate, dict):
        raise ValueError("candidate must be an object")
    candidate_id = candidate.get("candidate_id")
    recipe = candidate.get("validation_recipe")
    steps = recipe.get("steps") if isinstance(recipe, dict) else None
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise ValueError("candidate needs a candidate_id")
    if not isinstance(steps, list) or not steps:
        raise ValueError("candidate recipe needs at least one step")
    translated = []
    for step in steps:
        if not isinstance(step, dict):
            raise ValueError("candidate recipe contains a malformed step")
        translated.append({
            "step_id": step.get("step_id"),
            "method": step.get("method"),
            "path": step.get("path"),
            "headers": deepcopy(step.get("headers")),
            "params": deepcopy(step.get("params")),
            "body": deepcopy(step.get("body")),
            "body_format": step.get("body_format"),
            "expect": deepcopy(step.get("expect")),
            "confirm": deepcopy(step.get("confirm")),
            "extract": deepcopy(step.get("extract")),
            "note": "Search-generated candidate " + candidate_id,
        })
    capability_name = (candidate.get("capability_proposed", {}).get("name")
                       if isinstance(candidate.get("capability_proposed"), dict) else "")
    chain_type = ("mass_assignment_to_admin"
                  if "mass_assignment" in str(capability_name).casefold()
                  else "search_generated_candidate")
    hypothesis = Hypothesis(
        chain_type=chain_type,
        findings_used=[{"candidate_id": candidate_id}],
        reasoning=str(candidate.get("claim") or candidate.get("motivating_rationale") or ""),
        steps=translated,
        confidence=0.0,
        source="search_candidate",
    )
    hypothesis.candidate_missing_evidence = deepcopy(candidate.get("missing_evidence", []))
    hypothesis.candidate_id = candidate_id
    hypothesis.candidate_review_tier = candidate.get("review_tier")
    hypothesis.candidate_review_tier_reasons = deepcopy(candidate.get("review_tier_reasons", []))
    hypothesis.react_trace.append({"event": "candidate_link", "candidate_id": candidate_id})
    return hypothesis


def prepare_tier_a_auto_approval(candidate: dict, hypothesis: Hypothesis, target: str,
                                 scope, policy_version: str, events: list[dict]) -> bool:
    """Record automatic approval only for a current, ready, in-scope Tier A recipe.

    The candidate still passes the per-step approval callback at execution time,
    where the active scope is checked again immediately before every request.
    """
    if not isinstance(candidate, dict) or candidate.get("review_tier") != "A":
        return False

    reason = None
    gate = candidate.get("review_gate")
    if policy_version != REVIEW_TIER_POLICY_VERSION:
        reason = "tier_policy_version_mismatch"
    elif not isinstance(gate, dict) or gate.get("recipe_ready_for_validation_review") is not True:
        reason = "recipe_not_ready"
    elif (candidate.get("recipe_complete") is not True
          or candidate.get("recipe_scoped") is not True
          or candidate.get("recipe_strength") != "strong"
          or candidate.get("review_tier_reasons") != [
              "strong_in_scope_recipe_with_bound_variables_and_no_declared_gaps"
          ]
          or candidate.get("missing_evidence")
          or candidate.get("recipe_issues")
          or candidate.get("evidence_issues")):
        reason = "recipe_preflight_failed"
    elif not isinstance(scope, ScopeContract):
        reason = "active_scope_unavailable"

    if reason is None:
        try:
            scope.check_active()
            scope.check_url(target)
            recipe = candidate.get("validation_recipe")
            recipe_steps = recipe.get("steps") if isinstance(recipe, dict) else None
            if (not isinstance(recipe_steps, list) or not recipe_steps
                    or len(recipe_steps) != len(hypothesis.steps)):
                raise ValueError("empty recipe")
            for index, step in enumerate(hypothesis.steps):
                source_step = recipe_steps[index]
                if not isinstance(source_step, dict):
                    raise ValueError("malformed source recipe step")
                if any(source_step.get(field) != step.get(field) for field in (
                        "step_id", "method", "path", "headers", "params", "body",
                        "body_format", "expect", "confirm", "extract")):
                    raise ValueError("translated recipe differs from its source")
                checked = _safe_step(step, target, scope)
                scope.check_url(urljoin(target, checked["path"]))
                hypothesis.steps[index] = checked
        except (ValueError, TypeError, ScopeViolation):
            reason = "scope_or_step_preflight_failed"

    if reason is None:
        generated = _materialize_fresh_credentials(hypothesis)
        if generated:
            hypothesis.candidate_credentials_generated = True
            _mark_reviewed_credentials_for_redaction(hypothesis)
        recipe = candidate.get("validation_recipe")
        original_steps = recipe.get("steps") if isinstance(recipe, dict) else []
        has_account_setup = any(
            isinstance(step, dict)
            and str(step.get("method", "")).upper() == "POST"
            and str(step.get("path", "")).split("?", 1)[0].rstrip("/").casefold()
                in {"/api/users", "/rest/user/login"}
            for step in original_steps if isinstance(original_steps, list)
        )
        if has_account_setup and not _reviewed_credentials_are_fresh(candidate, hypothesis):
            reason = "fresh_credentials_incomplete"
        elif re.search(r"\{\{fresh_(?:email|password|message):", json.dumps(hypothesis.steps)):
            reason = "runner_value_materialization_failed"

    timestamp = datetime.now(timezone.utc).isoformat()
    hypothesis_id = f"H-{sum(item.get('kind') == 'hypothesis' for item in events if isinstance(item, dict)) + 1:03d}"
    candidate_id = str(candidate.get("candidate_id") or "")
    if reason is not None:
        events.append({
            "kind": "tier_a_auto_approval", "candidate_id": candidate_id,
            "action": "held_for_manual_review", "reason_code": reason,
            "review_tier": "A", "review_tier_policy_version": policy_version,
            "timestamp": timestamp,
        })
        return False

    review = {
        "status": "approved_tier_a_auto", "action": "auto_approve",
        "reason_code": "tier_a_current_policy_and_in_scope",
        "reviewed_at": timestamp, "steps": [], "hypothesis_id": hypothesis_id,
        "candidate_id": candidate_id, "review_tier": "A",
        "review_tier_policy_version": policy_version,
        "approval_mode": "automatic_structural_tier",
    }
    hypothesis.human_review = review
    events.append({
        "kind": "hypothesis", "hypothesis_id": hypothesis_id,
        "hypothesis_index": None, "candidate_id": candidate_id,
        "chain_type": hypothesis.chain_type, "action": "auto_approve",
        "reason_code": review["reason_code"], "review_tier": "A",
        "review_tier_policy_version": policy_version,
        "approval_mode": review["approval_mode"], "timestamp": timestamp,
    })
    return True


def approve_tier_a_candidate_step(hypothesis: Hypothesis, step_index: int, step: dict,
                                  target: str, events: list[dict], scope) -> bool:
    """Recheck a Tier A request and record its automatic step decision."""
    review = hypothesis.human_review if isinstance(hypothesis.human_review, dict) else {}
    timestamp = datetime.now(timezone.utc).isoformat()
    try:
        scope.check_active()
        checked = _safe_step(step, target, scope)
        scope.check_url(urljoin(target, checked["path"]))
    except (ValueError, TypeError, AttributeError, ScopeViolation):
        action = "blocked_scope"
        reason_code = "tier_a_step_preflight_failed"
        review.setdefault("steps", []).append({
            "hypothesis_id": review.get("hypothesis_id"),
            "step_index": step_index + 1, "action": action,
            "reason_code": reason_code, "reviewed_at": timestamp,
        })
        hypothesis.human_review = review
        events.append({"kind": "validation_step", "hypothesis_id": review.get("hypothesis_id"),
                       "candidate_id": getattr(hypothesis, "candidate_id", None),
                       "chain_type": hypothesis.chain_type, "step_index": step_index + 1,
                       "action": action, "reason_code": reason_code, "timestamp": timestamp})
        return False
    step.clear()
    step.update(checked)
    reason_code = "tier_a_in_scope_step"
    review.setdefault("steps", []).append({
        "hypothesis_id": review.get("hypothesis_id"),
        "step_index": step_index + 1, "action": "auto_approve",
        "reason_code": reason_code, "reviewed_at": timestamp,
    })
    hypothesis.human_review = review
    events.append({"kind": "validation_step", "hypothesis_id": review.get("hypothesis_id"),
                   "candidate_id": getattr(hypothesis, "candidate_id", None),
                   "chain_type": hypothesis.chain_type, "step_index": step_index + 1,
                   "action": "auto_approve", "reason_code": reason_code,
                   "review_tier": "A", "timestamp": timestamp})
    return True


def execute_reviewed_candidate(candidate: dict, base_url: str, *,
                               approve_step, scope=None, timeout: int = 10,
                               reviewed_hypothesis: Hypothesis | None = None) -> dict:
    """Execute a candidate only after its caller has obtained explicit review.

    `approve_step` is passed through to validate_hypothesis and is called once
    per request. The caller must use the live review gate; a missing callback
    is rejected so this helper cannot silently send requests.
    """
    if not callable(approve_step):
        raise ValueError("an explicit per-step review callback is required")
    candidate_id = candidate.get("candidate_id") if isinstance(candidate, dict) else None
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise ValueError("candidate needs a candidate_id")
    if reviewed_hypothesis is None:
        hypothesis = candidate_to_hypothesis(candidate)
    else:
        if getattr(reviewed_hypothesis, "candidate_id", None) != candidate_id:
            raise ValueError("reviewed hypothesis belongs to a different candidate")
        review_status = (reviewed_hypothesis.human_review.get("status")
                         if isinstance(reviewed_hypothesis.human_review, dict) else None)
        if not isinstance(review_status, str) or not review_status.startswith("approved"):
            raise ValueError("candidate must pass the intent review gate before execution")
        hypothesis = reviewed_hypothesis
    validate_hypothesis(
        hypothesis, base_url, timeout=timeout, scope=scope,
        approve_step=approve_step,
    )
    assessment = evidence_assessment(hypothesis.evidence, status=hypothesis.status)
    return {
        "candidate_id": candidate["candidate_id"],
        "review_status": hypothesis.human_review.get("status"),
        "validation_outcome": hypothesis.status,
        "validation_reason": hypothesis.validation_reason,
        "evidence_grade": assessment["grade"],
        "evidence": hypothesis.evidence,
        "hypothesis": hypothesis.to_dict(),
    }


def _safe_run_record(candidate_id, hypothesis, *, request_made, reason=None):
    assessment = evidence_assessment(hypothesis.evidence, status=hypothesis.status)
    observations = []
    for item in hypothesis.evidence:
        if not isinstance(item, dict):
            continue
        status_code = item.get("status_code")
        request_completed = item.get("request_completed") is True or (
            isinstance(item.get("method"), str)
            and type(status_code) is int and 100 <= status_code <= 599
        )
        observation = {
            "request_completed": request_completed,
            "status_code": status_code,
            "ok": item.get("ok"),
            "assertions": item.get("assertions", []),
            "confirmation_ok": item.get("confirmation_ok"),
        }
        method = item.get("method")
        if isinstance(method, str):
            observation["method"] = method.upper()
        raw_url = item.get("url") or item.get("path")
        if isinstance(raw_url, str):
            try:
                parsed = urlsplit(raw_url)
                path = parsed.path if parsed.scheme or parsed.netloc else raw_url.split("?", 1)[0]
            except ValueError:
                path = ""
            if path.startswith("/") and not any(ord(char) < 32 for char in path):
                observation["path"] = path
        json_paths = response_json_paths(item)
        if json_paths:
            observation["response_json_paths"] = json_paths
        observations.append(observation)
    record = {
        "schema_version": 1,
        "candidate_id": candidate_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "review_decision": hypothesis.human_review,
        "request_made": request_made,
        "chain_outcome": hypothesis.status,
        "validation_reason": reason or hypothesis.validation_reason,
        "evidence_grade": assessment["grade"],
        "verification_state": assessment["verification_state"],
        "observations": observations,
    }
    if request_made and hypothesis.status == "confirmed":
        chain_report = {"chains_confirmed": [{
            "status": "confirmed",
            "chain_type": hypothesis.chain_type,
            "principal_context": hypothesis.principal_context,
            "steps": hypothesis.steps,
            "evidence": hypothesis.evidence,
        }]}
        try:
            linked_evidence, linked_records = build_linked_chain_observation(
                chain_report, dataset_id=f"candidate-validation-{candidate_id.lower()}"
            )
            record["linked_evidence"] = {
                "evidence": linked_evidence,
                "records": linked_records,
            }
        except (TypeError, ValueError):
            record["linked_evidence"] = None
            record["linked_evidence_status"] = "projection_unavailable"
        else:
            record["linked_evidence_status"] = "projected"
    return record


def _reviewed_credentials_are_fresh(candidate: dict, hypothesis: Hypothesis) -> bool:
    """Require concrete, fresh credential edits for every reviewed auth step."""
    recipe = candidate.get("validation_recipe") if isinstance(candidate, dict) else None
    original_steps = recipe.get("steps") if isinstance(recipe, dict) else None
    original_by_id = {
        step.get("step_id"): step for step in original_steps or []
        if isinstance(step, dict) and isinstance(step.get("step_id"), str)
    }
    credential_steps = []
    registrations_requiring_login = []
    logins = []
    registration_emails = set()

    for step in hypothesis.steps:
        if not isinstance(step, dict):
            continue
        body = step.get("body") if isinstance(step.get("body"), dict) else {}
        if not any(key in body for key in ("email", "password", "repeatPassword")):
            continue
        credential_steps.append(step)
        email, password = body.get("email"), body.get("password")
        values = [email, password]
        if any(not isinstance(value, str) or not value.strip() or "{{" in value
               for value in values):
            return False

        original = original_by_id.get(step.get("step_id"), {})
        old_body = original.get("body") if isinstance(original.get("body"), dict) else {}
        for key in ("email", "password", "repeatPassword"):
            if key in old_body and body.get(key) in (None, "", old_body[key]):
                return False

        method = str(step.get("method", "")).upper()
        path = str(step.get("path", "")).split("?", 1)[0].rstrip("/").casefold()
        if method == "POST" and path == "/api/users":
            repeated = body.get("repeatPassword")
            if not isinstance(repeated, str) or repeated != password:
                return False
            normalized_email = email.strip().casefold()
            if normalized_email in registration_emails:
                return False
            registration_emails.add(normalized_email)
            pair = (normalized_email, password)
            original_email = old_body.get("email")
            other_account = (isinstance(original_email, str)
                             and re.fullmatch(r"\{\{fresh_email:other\}\}", original_email))
            if not other_account:
                registrations_requiring_login.append(pair)
        elif method == "POST" and path == "/rest/user/login":
            logins.append((email.strip().casefold(), password))

    if not credential_steps:
        return False
    if registrations_requiring_login and any(pair not in logins for pair in registrations_requiring_login):
        return False
    return True


def _materialize_fresh_credentials(hypothesis: Hypothesis) -> list[str]:
    """Replace fresh account placeholders once per run; return names, not values."""
    generated = {}

    def value_for(kind, role):
        key = f"{kind}:{role}"
        if key not in generated:
            if kind == "email":
                generated[key] = f"candidate-{role}-{secrets.token_hex(8)}@example.test"
            elif kind == "message":
                generated[key] = f"Authorized discovery test {secrets.token_hex(8)}"
            else:
                generated[key] = secrets.token_hex(24)
            hypothesis.runtime_secrets[f"candidate_{kind}_{role}"] = generated[key]
        return generated[key]

    def replace(value):
        if isinstance(value, str):
            value = _FRESH_CREDENTIAL_PLACEHOLDER.sub(
                lambda match: value_for(match.group(1), match.group(2)), value,
            )
            return _FRESH_MESSAGE_PLACEHOLDER.sub(lambda _: value_for("message", "review"), value)
        if isinstance(value, dict):
            return {key: replace(item) for key, item in value.items()}
        if isinstance(value, list):
            return [replace(item) for item in value]
        return value

    for step in hypothesis.steps:
        if isinstance(step, dict):
            for field in ("path", "headers", "params", "body", "expect", "confirm"):
                if field in step:
                    step[field] = replace(step[field])
    return sorted(generated)


def _mark_reviewed_credentials_for_redaction(hypothesis: Hypothesis) -> None:
    """Keep edited account values out of validator evidence and run summaries."""
    for index, step in enumerate(hypothesis.steps):
        body = step.get("body") if isinstance(step, dict) else None
        if not isinstance(body, dict):
            continue
        for field in ("email", "password", "repeatPassword"):
            value = body.get(field)
            if isinstance(value, str) and value:
                hypothesis.runtime_secrets[f"reviewed_{index}_{field}"] = value


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review and validate one search-generated candidate")
    parser.add_argument("candidate_file", type=Path)
    parser.add_argument("--candidate-id", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("-o", "--output", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")
    try:
        document = json.loads(args.candidate_file.read_text(encoding="utf-8"))
        candidates = document.get("candidates") if isinstance(document, dict) else None
        candidate = next((item for item in candidates or []
                          if isinstance(item, dict) and item.get("candidate_id") == args.candidate_id), None)
        if candidate is None:
            raise ValueError("candidate_id was not found in candidate file")
        hypothesis = candidate_to_hypothesis(candidate)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))

    scope = ScopeContract.for_target(args.target)
    events = []
    generated_credentials = _materialize_fresh_credentials(hypothesis)
    if generated_credentials:
        hypothesis.candidate_credentials_generated = True
        _mark_reviewed_credentials_for_redaction(hypothesis)
    approved = review_hypotheses([hypothesis], args.target, events, scope=scope, audience="guided")
    if not approved:
        record = _safe_run_record(args.candidate_id, hypothesis, request_made=False,
                                  reason="Candidate was not approved at the review gate")
    else:
        if not _reviewed_credentials_are_fresh(candidate, hypothesis):
            hypothesis.human_review["status"] = "deferred"
            hypothesis.human_review["reason_code"] = "fresh_credentials_incomplete"
            record = _safe_run_record(args.candidate_id, hypothesis, request_made=False,
                                      reason=("Fresh concrete credentials are required for every account setup and login step; "
                                              "registration emails must differ and each login must match its registration"))
        else:
            _mark_reviewed_credentials_for_redaction(hypothesis)
            def approve_step(hypothesis, step_index, step):
                return approve_validation_step(hypothesis, step_index, step, args.target,
                                               events, scope=scope, audience="guided")
            validate_hypothesis(hypothesis, args.target, scope=scope,
                                approve_step=approve_step)
            record = _safe_run_record(
                args.candidate_id, hypothesis,
                request_made=any(
                    isinstance(item, dict) and isinstance(item.get("method"), str)
                    and type(item.get("status_code")) is int
                    and 100 <= item["status_code"] <= 599
                    for item in hypothesis.evidence
                ),
            )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"Saved candidate validation result: {args.output}")
    print(f"candidate={record['candidate_id']} review={record['review_decision'].get('status')} "
          f"request_made={record['request_made']} outcome={record['chain_outcome']} "
          f"grade={record['evidence_grade']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
