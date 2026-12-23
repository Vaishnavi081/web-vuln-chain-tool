"""Classify model proposals against independent deterministic edges."""

from __future__ import annotations

from ai.schemas import SemanticProposal, ProposalVerification
from evidence.passive_dependencies import PassiveDependencyResult


def proposal_pairs(proposal: SemanticProposal) -> set[tuple[str, str]]:
    return {(source, target) for source in proposal.source_operation_ids
            for target in proposal.target_operation_ids if source != target}


def classify_proposals(proposals: tuple[SemanticProposal, ...],
                       verifications: tuple[ProposalVerification, ...],
                       result: PassiveDependencyResult) -> list[dict]:
    known = {(item.producer_operation_id, item.consumer_operation_id)
             for item in result.dependency_candidates}
    ambiguous = [
        {participant.operation_id for participant in correlation.participants if participant.operation_id}
        for correlation in result.correlations
        if correlation.status.startswith("ambiguous_") or correlation.status in {
            "temporal_overlap", "capture_order_only", "timestamp_completion_unknown",
            "entry_order_conflict",
        }
    ]
    verified = {item.proposal_id: item for item in verifications}
    seen: set[tuple[str, str]] = set()
    rows = []
    for proposal in proposals:
        verification = verified[proposal.proposal_id]
        pairs = proposal_pairs(proposal)
        if verification.structural_status != "structurally_valid":
            category = "unsupported"
        elif pairs and pairs <= seen:
            category = "duplicate"
        elif pairs and pairs <= known:
            category = "already_known"
        elif any(pair[0] in members and pair[1] in members
                 for pair in pairs for members in ambiguous):
            category = "ambiguous"
        else:
            category = "new_inferred"
        seen.update(pairs)
        rows.append({
            "proposal_id": proposal.proposal_id,
            "category": category,
            "operation_pairs": [list(pair) for pair in sorted(pairs)],
            "structural_status": verification.structural_status,
            "evidence_support_status": verification.evidence_support_status,
            "uncertainty": proposal.uncertainty,
            "reason_codes": list(verification.reason_codes),
        })
    return rows
