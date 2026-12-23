from dataclasses import replace

from evidence.interaction_links import (
    InteractionValueOccurrence,
    derive_response_to_path_links,
)
from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding
from evidence.relationships import build_resource_relationship_model


def _observation(reference, route, method, *, response=(), principal=None):
    observation = observation_from_finding(
        {
            "finding_id": reference,
            "type": "endpoint",
            "source": "har",
            "value": "https://app.example" + route,
            "detail": {"method": method, "response_json_paths": list(response)},
        }
    )
    return replace(observation, principal_ref=principal) if principal else observation


def _occurrence(
    observation, source, location, *, started, completed, value="R-flow-01"
):
    return InteractionValueOccurrence(
        observation_id=observation.observation_id,
        value_ref=value,
        source=source,
        location=location,
        request_started_at=started,
        request_completed_at=completed,
    )


def test_response_value_to_later_path_derives_value_flow_without_claiming_resource_identity():
    create = _observation(
        "F-501",
        "/publish",
        "POST",
        response=("payload.entry.reference",),
        principal="P-writer",
    )
    read = _observation(
        "F-502",
        "/viewer/{opaque}",
        "GET",
        response=("payload.creator",),
        principal="P-reader",
    )
    inventory = build_operation_inventory([create, read])
    derivation = derive_response_to_path_links(
        inventory,
        [
            _occurrence(
                create,
                "response_json",
                "response_json:payload.entry.reference",
                started="2026-12-23T10:00:00Z",
                completed="2026-12-23T10:00:01Z",
            ),
            _occurrence(
                read,
                "request_path_segment",
                "request_path_segment[2]",
                started="2026-12-23T10:00:02Z",
                completed="2026-12-23T10:00:03Z",
            ),
        ],
    )

    assert derivation.diagnostics["derived_response_to_path_link_count"] == 1
    assert (
        derivation.links[0].producer_operation_id
        != derivation.links[0].consumer_operation_id
    )
    model = build_resource_relationship_model(inventory)
    relation = model.assess(
        derivation.links[0].producer_operation_id,
        derivation.links[0].consumer_operation_id,
    )
    assert relation.status == "unknown"
    assert relation.principal_context_relation == "unknown"
    assert derivation.links[0].evidence_kind == "observed_value_flow"
    assert derivation.links[0].resource_identity_status == "not_established"

    candidate, = analyze_offline_candidates(
        inventory,
        assess_contract_readiness(inventory),
        model,
        derivation.links,
    ).proposals
    assert candidate.resource_relationship.status == "unknown"
    assert candidate.lifecycle.semantic_assessment == "unknown"
    assert candidate.reason_codes[0] == "OBSERVED_CROSS_PRINCIPAL_VALUE_FLOW"
    assert candidate.interaction_link_ids == (derivation.links[0].link_id,)
    assert candidate.validation_eligible is False
    assert "relationship.resource_identity" in candidate.missing_prerequisites


def test_ambiguous_or_overlapping_value_recurrence_does_not_create_link():
    first_create = _observation(
        "F-511", "/publish/a", "POST", response=("payload.reference",)
    )
    second_create = _observation(
        "F-512", "/publish/b", "POST", response=("payload.reference",)
    )
    read = _observation("F-513", "/viewer/{opaque}", "GET")
    inventory = build_operation_inventory([first_create, second_create, read])
    shared = [
        _occurrence(
            first_create,
            "response_json",
            "response_json:payload.reference",
            started="2026-12-23T10:00:00Z",
            completed="2026-12-23T10:00:01Z",
        ),
        _occurrence(
            second_create,
            "response_json",
            "response_json:payload.reference",
            started="2026-12-23T10:00:00Z",
            completed="2026-12-23T10:00:01Z",
        ),
        _occurrence(
            read,
            "request_path_segment",
            "request_path_segment[2]",
            started="2026-12-23T10:00:02Z",
            completed="2026-12-23T10:00:03Z",
        ),
    ]

    ambiguous = derive_response_to_path_links(inventory, shared)
    assert ambiguous.links == ()
    assert ambiguous.diagnostics["ambiguous_reference_count"] == 1

    overlap_inventory = build_operation_inventory([first_create, read])
    overlapping = derive_response_to_path_links(
        overlap_inventory,
        [
            _occurrence(
                first_create,
                "response_json",
                "response_json:payload.reference",
                started="2026-12-23T10:00:00Z",
                completed="2026-12-23T10:00:03Z",
            ),
            _occurrence(
                read,
                "request_path_segment",
                "request_path_segment[2]",
                started="2026-12-23T10:00:02Z",
                completed="2026-12-23T10:00:04Z",
            ),
        ],
    )
    assert overlapping.links == ()
    assert overlapping.diagnostics["overlapping_or_unordered_pair_count"] == 1
