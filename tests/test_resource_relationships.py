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
    assert "relationship.distinct_principals" in candidate.missing_prerequisites
    assert candidate.validation_eligible is False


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
