"""Explicit resource comparisons provide provenance without inventing ownership."""

from dataclasses import replace

import pytest

from evidence.candidates import analyze_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding
from evidence.relationships import (ResourceRelationshipClaim,
                                    build_resource_relationship_model)


def _observation(reference, route, method, *, source="har", response=(), origin="app.example"):
    return observation_from_finding({
        "finding_id": reference, "type": "endpoint", "source": source,
        "value": f"https://{origin}{route}",
        "detail": {"method": method, "response_json_paths": list(response)},
    })


def _pair(source="har"):
    create = _observation("F-301", "/items", "POST", source=source, response=("item.id",))
    read = _observation("F-302", "/items/{id}", "GET", source=source,
                        response=("item.owner.id",))
    return create, read, build_operation_inventory([create, read])


def _claim(left, right, *, comparison="same_resource", basis="observed",
           left_ref="R-item", right_ref="R-item"):
    return ResourceRelationshipClaim(left.observation_id, right.observation_id,
                                     left_ref, right_ref, comparison, basis)


def test_observed_resource_link_is_cited_but_does_not_claim_authorization():
    create, read, inventory = _pair()
    model = build_resource_relationship_model(inventory, [_claim(create, read)])
    operations = {item.route_template: item.operation_id for item in inventory.operations}
    relation = model.assess(operations["/items"], operations["/items/{id}"])
    assert relation.status == "observed"
    assert relation.supporting_evidence_ids == (model.evidence[0].evidence_id,)
    assert relation.observation_ids == tuple(sorted((create.observation_id, read.observation_id)))
    assert relation.principal_context_relation == "unknown"
    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), model).proposals
    assert candidate.resource_relationship == relation
    assert candidate.lifecycle.semantic_assessment == "suggested"
    assert candidate.lifecycle.evidence_completeness == "incomplete"
    assert candidate.validation_eligible is False
    assert "relationship.object_owner" in candidate.missing_prerequisites


def test_documented_inferred_unknown_and_conflicting_relations_are_distinct():
    create, read, inventory = _pair("openapi")
    left, right = [item.operation_id for item in inventory.operations]
    unknown = build_resource_relationship_model(inventory).assess(left, right)
    assert unknown.status == "unknown"
    documented = build_resource_relationship_model(
        inventory, [_claim(create, read, basis="documented")]).assess(left, right)
    assert documented.status == "documented"
    inferred = build_resource_relationship_model(
        inventory, [_claim(create, read, basis="inferred")]).assess(left, right)
    assert inferred.status == "inferred"
    distinct = _claim(create, read, comparison="different_resource", basis="documented",
                      right_ref="R-other")
    conflict_model = build_resource_relationship_model(
        inventory, [_claim(create, read, basis="documented"), distinct])
    conflict = conflict_model.assess(left, right)
    assert conflict.status == "conflicting"
    assert conflict.supporting_evidence_ids and conflict.contradicting_evidence_ids
    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), conflict_model).proposals
    assert candidate.lifecycle.semantic_assessment == "conflicting"
    assert candidate.uncertainty == "conflicting_evidence"
    assert candidate.validation_eligible is False


def test_principal_references_are_context_only():
    create, read, _ = _pair()
    create = replace(create, observation_id="EO-create-owner", principal_ref="P-owner")
    read = replace(read, observation_id="EO-read-actor", principal_ref="P-actor")
    inventory = build_operation_inventory([create, read])
    model = build_resource_relationship_model(inventory, [_claim(create, read)])
    ids = [item.operation_id for item in inventory.operations]
    assert model.assess(*ids).principal_context_relation == "distinct_references"
    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), model).proposals
    assert "distinct_principal_contexts" in {signal.kind for signal in candidate.trigger_signals}
    assert "relationship.authorization_boundary" in candidate.missing_prerequisites
    assert candidate.validation_eligible is False


def test_recorded_cross_principal_resource_reference_proposes_without_field_name_cues():
    create = replace(
        _observation("F-401", "/entries", "POST", response=("entry.reference",)),
        observation_id="EO-entry-owner", principal_ref="P-owner", session_ref="S-owner",
    )
    read = replace(
        _observation("F-402", "/viewer/{opaque}", "GET",
                     response=("entry.createdBy.actor",)),
        observation_id="EO-entry-reader", principal_ref="P-reader", session_ref="S-reader",
    )
    inventory = build_operation_inventory([create, read])
    model = build_resource_relationship_model(inventory, [_claim(create, read)])

    candidate, = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), model
    ).proposals

    assert candidate.family == "multi_session_idor_read"
    assert candidate.status == "incomplete"
    assert candidate.validation_eligible is False
    assert candidate.reason_codes[0] == "OBSERVED_CROSS_PRINCIPAL_RESOURCE_REFERENCE"
    assert {signal.kind for signal in candidate.trigger_signals} == {
        "observed_same_resource", "distinct_principal_contexts",
    }
    assert candidate.missing_prerequisites == (
        "relationship.authorization_boundary", "effect.authorization_impact",
    )
    assert "the shared value is an object reference rather than another workflow token" in candidate.missing_semantic_evidence


def test_non_observed_cross_principal_relationship_does_not_bypass_field_gate():
    create = replace(
        _observation("F-411", "/entries", "POST", source="openapi",
                     response=("entry.reference",)),
        observation_id="EO-create-owner", principal_ref="P-owner",
    )
    read = replace(
        _observation("F-412", "/viewer/{reference}", "GET", source="openapi",
                     response=("entry.createdBy.actor",)),
        observation_id="EO-read-actor", principal_ref="P-reader",
    )
    inventory = build_operation_inventory([create, read])
    documented = build_resource_relationship_model(
        inventory, [_claim(create, read, basis="documented")]
    )

    analysis = analyze_offline_candidates(
        inventory, assess_contract_readiness(inventory), documented
    )

    assert analysis.proposals == ()
    assert any({"OBJECT_ID_FIELD_ABSENT", "OWNER_FIELD_ABSENT"}
               <= set(item.reason_codes) for item in analysis.rejections)


def test_same_or_unknown_principal_context_does_not_create_generic_idor_candidate():
    for principal_refs in ((None, None), ("P-same", "P-same")):
        create = replace(
            _observation("F-421", "/entries", "POST", response=("entry.reference",)),
            observation_id="EO-create", principal_ref=principal_refs[0],
        )
        read = replace(
            _observation("F-422", "/viewer/{reference}", "GET",
                         response=("entry.createdBy.actor",)),
            observation_id="EO-read", principal_ref=principal_refs[1],
        )
        inventory = build_operation_inventory([create, read])
        model = build_resource_relationship_model(inventory, [_claim(create, read)])

        analysis = analyze_offline_candidates(
            inventory, assess_contract_readiness(inventory), model
        )

        assert analysis.proposals == ()


def test_claims_require_opaque_refs_bound_operations_and_appropriate_sources():
    create, read, inventory = _pair("openapi")
    with pytest.raises(ValueError, match="opaque"):
        _claim(create, read, left_ref="private@example.test")
    with pytest.raises(ValueError, match="disagrees"):
        _claim(create, read, comparison="different_resource")
    with pytest.raises(ValueError, match="recorded"):
        build_resource_relationship_model(inventory, [_claim(create, read)])
    with pytest.raises(ValueError, match="two bound operations"):
        build_resource_relationship_model(inventory, [_claim(create, replace(read, observation_id="EO-missing"),
                                                              basis="documented")])
    other = _observation("F-303", "/items/{id}", "GET", source="openapi",
                         origin="other.example")
    mixed = build_operation_inventory([create, other])
    with pytest.raises(ValueError, match="origins"):
        build_resource_relationship_model(mixed, [_claim(create, other, basis="documented")])
