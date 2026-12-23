"""User-facing passive candidate reports for HAR files supplied to the CLI."""

from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit

from evidence.candidates import CandidateProposal, analyze_passive_candidates
from evidence.passive_dependencies import infer_passive_dependencies_from_har


_VALUE_LIKE_SEGMENT = re.compile(r"(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_-]{8,}\Z")
_TEMPLATE_VARIABLE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")


def _safe_report_route(route: str) -> str:
    """Keep route structure while templating identifier-shaped path values."""
    segments = route.split("/")
    return "/".join(
        "{redacted}"
        if (
            len(segment) >= 24
            or (segment.isdigit() and len(segment) >= 5)
            or _VALUE_LIKE_SEGMENT.fullmatch(segment)
        )
        else segment
        for segment in segments
    )


def _candidate_report(candidate: CandidateProposal, inventory) -> dict:
    operations = {item.operation_id: item for item in inventory.operations}
    operation_roles = []
    for role, operation_id in candidate.operation_roles:
        operation = operations[operation_id]
        operation_roles.append(
            {
                "role": role,
                "operation_id": operation_id,
                "method": operation.method,
                "route_template": _safe_report_route(operation.route_template),
                "origin": operation.origin,
            }
        )
    return {
        "candidate_id": candidate.candidate_id,
        "family_hypothesis": candidate.family,
        "contract_id": candidate.contract_id,
        "operation_roles": operation_roles,
        "observation_ids": list(candidate.observation_ids),
        "interaction_link_ids": list(candidate.interaction_link_ids),
        "authorization_grant_inference_ids": [
            item.value for item in candidate.trigger_signals
            if item.kind == "authorization_grant_inference"
        ],
        "reader_relation_to_grant": next(
            (item.value for item in candidate.trigger_signals
             if item.kind == "reader_outside_captured_grantee"),
            None,
        ),
        "status": candidate.status,
        "semantic_assessment": candidate.lifecycle.semantic_assessment,
        "evidence_completeness": candidate.lifecycle.evidence_completeness,
        "reason_codes": list(candidate.reason_codes),
        "trigger_signals": [asdict(item) for item in candidate.trigger_signals],
        "resource_relationship": {
            "status": candidate.resource_relationship.status,
            "principal_context_relation": candidate.resource_relationship.principal_context_relation,
            "supporting_evidence_ids": list(
                candidate.resource_relationship.supporting_evidence_ids
            ),
            "evidence_basis": sorted({
                item.basis for item in candidate.resource_relationship.claim_evidence
            }),
        },
        "assumptions": list(candidate.assumptions),
        "missing_prerequisites": list(candidate.missing_prerequisites),
        "missing_semantic_evidence": list(candidate.missing_semantic_evidence),
        "validation_eligible": candidate.validation_eligible,
        "validation_dispatched": False,
    }


def analyze_har_inputs(paths, target_url: str) -> dict:
    """Normalize supplied HARs, discover passive candidates, and explain gaps.

    This function is invoked by the ordinary ``--har`` CLI path. It does not
    load a profile and it never dispatches validation requests.
    """
    artifacts = []
    for raw_path in paths:
        path = Path(raw_path).expanduser().resolve()
        passive = infer_passive_dependencies_from_har(path, target_url)
        raw_bytes = path.read_bytes()
        analysis = analyze_passive_candidates(passive)
        artifacts.append(
            {
                "artifact_name": path.name,
                "input_sha256": sha256(raw_bytes).hexdigest(),
                "origin_filter": "exact_target_origin",
                "observation_count": len(passive.inventory.observations),
                "operation_count": len(passive.inventory.operations),
                "route_templates_by_source_reference": {
                    item.source_reference: _safe_report_route(item.route_template)
                    for item in passive.inventory.observations
                    if item.source_reference and item.route_template
                },
                "observations": [
                    {
                        "observation_id": item.observation_id,
                        "source_reference": item.source_reference,
                        "source": item.source,
                        "observation_mode": item.observation_mode,
                        "route_template": _safe_report_route(item.route_template),
                        "method": item.method,
                        "request_fields": list(item.request_fields),
                        "response_fields": list(item.response_fields),
                        "principal_ref": item.principal_ref,
                        "session_ref": item.session_ref,
                        "principal_context_available": item.principal_ref is not None,
                    }
                    for item in passive.inventory.observations
                ],
                "principal_context_evidence": [
                    asdict(item) for item in passive.principal_context_evidence
                ],
                "resource_identity_inferences": [
                    asdict(item) for item in passive.resource_identity_inferences
                ],
                "authorization_grant_inferences": [
                    asdict(item) for item in passive.authorization_grant_inferences
                ],
                "interaction_links": [
                    asdict(item) for item in passive.interaction_links
                ],
                "resource_identity_evidence_count": len(
                    passive.resource_relationships.evidence
                ),
                "candidates": [
                    _candidate_report(item, passive.inventory)
                    for item in analysis.proposals
                ],
                "rejections": [asdict(item) for item in analysis.rejections],
                "omitted_rejections": analysis.omitted_rejections,
                "diagnostics": passive.diagnostics,
            }
        )
    candidates = [item for artifact in artifacts for item in artifact["candidates"]]
    return {
        "schema_version": 2,
        "status": "completed",
        "source": "operator_supplied_har",
        "profile_used": False,
        "artifacts": artifacts,
        "candidate_count": len(candidates),
        "incomplete_candidate_count": sum(
            item["status"] == "incomplete" for item in candidates
        ),
        "validation_eligible_candidate_count": sum(
            item["validation_eligible"] for item in candidates
        ),
        "validation_requests_dispatched": 0,
        "validation_boundary": "passive_har_candidates_are_not_connected_to_validation",
    }


def redact_har_routes_in_report(report: dict, route_hints, passive_report: dict) -> dict:
    """Replace concrete HAR routes with normalized templates in report output.

    The live in-memory findings stay untouched. Report strings that contain an
    imported concrete HAR URL are rewritten only when the normalized HAR
    observation supplies a different route template.
    """
    templates_by_reference = {
        reference: template
        for artifact in passive_report.get("artifacts", [])
        for reference, template in artifact.get(
            "route_templates_by_source_reference", {}
        ).items()
        if isinstance(reference, str) and isinstance(template, str)
    }
    replacements = {}
    route_patterns = []
    for finding in route_hints:
        reference = finding.get("finding_id")
        template = templates_by_reference.get(reference)
        concrete = finding.get("value")
        if not template or not isinstance(concrete, str):
            continue
        parsed = urlsplit(concrete)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.path == template:
            continue
        safe = urlunsplit((parsed.scheme, parsed.netloc, template, "", ""))
        replacements[concrete] = safe
        replacements[parsed.path] = template
        route_parts = []
        cursor = 0
        for variable in _TEMPLATE_VARIABLE.finditer(template):
            route_parts.append(re.escape(template[cursor:variable.start()]))
            route_parts.append(r"[^/?#\s\"'<>]+")
            cursor = variable.end()
        route_parts.append(re.escape(template[cursor:]))
        route_pattern = "".join(route_parts)
        # Match both the imported route and other concrete identifiers at the
        # same templated route, including URLs recorded by later validation.
        origin_pattern = re.escape(f"{parsed.scheme}://{parsed.netloc}")
        route_patterns.append((re.compile(
            rf"(?<![A-Za-z0-9._~:/-])(?P<origin>{origin_pattern})?"
            rf"(?P<route>{route_pattern})(?=$|[/?#\s\"'<>])"
        ), template))
    ordered = sorted(replacements.items(), key=lambda item: len(item[0]), reverse=True)
    unique_route_patterns = list(dict.fromkeys(route_patterns))

    def sanitize(value):
        if isinstance(value, str):
            for concrete, safe in ordered:
                value = value.replace(concrete, safe)
            for pattern, template in unique_route_patterns:
                value = pattern.sub(
                    lambda match: (match.group("origin") or "") + template,
                    value,
                )
            return value
        if isinstance(value, list):
            return [sanitize(item) for item in value]
        if isinstance(value, tuple):
            return tuple(sanitize(item) for item in value)
        if isinstance(value, dict):
            return {sanitize(key): sanitize(item) for key, item in value.items()}
        return value

    return sanitize(report)
