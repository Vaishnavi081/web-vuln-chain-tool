"""Build a conservative evidence document from normalized recon findings."""

from __future__ import annotations

from hashlib import sha256
import json
from urllib.parse import urlsplit


_CANDIDATE_CLASSES = {
    "authn", "authz", "exposure", "injection", "session", "data_flow",
    "client_policy",
}


def select_candidate_findings(findings: list[dict], *, limit: int = 40):
    """Keep behavior-relevant findings and cap the candidate prompt input."""
    if not isinstance(findings, list) or type(limit) is not int or limit < 1:
        raise ValueError("findings must be a list and limit must be positive")
    selected = [item for item in findings
                if isinstance(item, dict) and item.get("primary_class") in _CANDIDATE_CLASSES]
    selected = selected[:limit]
    summary = {
        "input_count": len(findings),
        "selected_count": len(selected),
        "excluded_count": len(findings) - len(selected),
        "limit": limit,
        "selected_classes": sorted({item.get("primary_class") for item in selected}),
    }
    return selected, summary


def build_evidence_from_findings(findings: list[dict], *, dataset_id: str) -> tuple[dict, list[dict]]:
    """Project route-level observations without upgrading them to behavior proof.

    Only observed route metadata, response status/media type, and header names
    are retained. Suggested validation steps and arbitrary values are omitted.
    """
    if not isinstance(findings, list) or not isinstance(dataset_id, str) or not dataset_id.strip():
        raise ValueError("findings must be a list and dataset_id must be nonempty")
    evidence_rows, records = [], []
    for index, finding in enumerate(findings, 1):
        if not isinstance(finding, dict):
            continue
        record_id = finding.get("finding_id") or finding.get("id")
        if not isinstance(record_id, str) or not record_id.strip():
            record_id = f"RECON-{index:04d}"
        raw_url = finding.get("value") or finding.get("url") or ""
        parsed = urlsplit(str(raw_url))
        path = parsed.path if parsed.scheme or parsed.netloc else str(raw_url).split("?", 1)[0]
        if not path.startswith("/"):
            path = "/" + path
        context = finding.get("response_context") if isinstance(finding.get("response_context"), dict) else {}
        observation = {
            "observation_kind": "recon_route_metadata",
            "route": path[:512],
            "source": str(finding.get("source") or "unknown")[:80],
            "finding_type": str(finding.get("type") or "unknown")[:120],
        }
        status = context.get("status")
        if type(status) is int and 100 <= status <= 599:
            observation["response_status"] = status
        media_type = context.get("media_type")
        if isinstance(media_type, str) and len(media_type) <= 100:
            observation["media_type"] = media_type
        header_names = context.get("header_names")
        if isinstance(header_names, list):
            observation["response_header_names"] = sorted({
                value.casefold() for value in header_names
                if isinstance(value, str) and len(value) <= 80
            })[:80]
        span_id = "E01_recon_route_metadata"
        span = json.dumps(observation, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        finding_copy = dict(finding)
        finding_copy["record_id"] = record_id
        finding_copy["evidence_spans"] = {span_id: span}
        records.append(finding_copy)
        evidence_rows.append({"record_id": record_id, "evidence": {span_id: span}})
    evidence = {
        "schema_version": 1,
        "dataset_id": dataset_id.strip(),
        "kind": "recorded",
        "evidence_projection": "recon_route_metadata_v1",
        "evidence_note": "Route-level metadata only; no request body values or security behavior inferred.",
        "records": evidence_rows,
    }
    evidence["source_findings_sha256"] = sha256(
        json.dumps(evidence_rows, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return evidence, records
