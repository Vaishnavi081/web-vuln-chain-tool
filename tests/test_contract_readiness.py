"""Passive contract diagnostics never turn reported metadata into proof of effect."""

from dataclasses import asdict
import socket

from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding


def _observation(path, method, source="openapi", finding_id="F-001", *,
                 request_fields=(), response_fields=(), route_template=None):
    detail = {"method": method, "body_fields": list(request_fields),
              "response_json_paths": list(response_fields)}
    if route_template is not None:
        detail["route_template"] = route_template
    return observation_from_finding({
        "finding_id": finding_id, "type": "endpoint", "source": source,
        "value": "https://app.example" + path,
        "detail": detail,
    })


def _contracts(*observations, profile=None, origin=None):
    readiness = assess_contract_readiness(
        build_operation_inventory(list(observations)), profile, origin=origin,
    )
    return {item.family: {part.prerequisite_id: part for part in item.prerequisites}
            for item in readiness.contracts}


def test_reported_operation_is_inferred_and_missing_route_is_not_absence():
    profile = {
        "register_path": "/register", "login_path": "/login", "protected_path": "/admin",
        "privilege_values": {"role": "admin"},
        "admin_confirmation": {"json_equals": {"role": "admin"}},
    }
    parts = _contracts(_observation("/register", "POST", "openapi"), profile=profile)[
        "mass_assignment_to_admin"
    ]
    assert parts["operation.register"].status == "inferred"
    assert parts["operation.register"].reason_code == "OPERATION_REPORTED_OR_DOCUMENTED"
    assert parts["operation.register"].evidence_ids
    assert parts["operation.login"].status == "missing"
    assert parts["operation.login"].reason_code == "OPERATION_NOT_OBSERVED"
    assert parts["operation.login"].evidence_ids == ()
    assert parts["effect.final_confirmation"].status == "inferred"
    assert parts["effect.final_confirmation"].evidence_ids == ()


def test_recorded_metadata_supports_operation_coverage_without_proving_effect():
    profile = {"register_path": "/register"}
    part = _contracts(_observation("/register", "POST", "har"), profile=profile)[
        "mass_assignment_to_admin"
    ]["operation.register"]
    assert part.status == "supported"
    assert part.reason_code == "OPERATION_RECORDED"
    assert "does not establish" in part.limitations[0]


def test_unknown_method_stays_unassessable():
    part = _contracts(_observation("/register", None), profile={"register_path": "/register"})[
        "mass_assignment_to_admin"
    ]["operation.register"]
    assert part.status == "not_assessable"
    assert part.reason_code == "METHOD_UNKNOWN"
    assert part.evidence_ids


def test_field_diagnostics_preserve_reported_and_recorded_evidence():
    profile = {"register_path": "/register", "privilege_values": {"role": "admin"}}
    reported = _contracts(_observation("/register", "POST", "openapi",
                                       request_fields=("role",)), profile=profile)[
        "mass_assignment_to_admin"
    ]["field.request.privilege"]
    assert reported.status == "inferred"
    assert reported.reason_code == "FIELD_REPORTED_OR_DOCUMENTED"
    assert reported.evidence_ids

    recorded = _contracts(_observation("/register", "POST", "har",
                                       request_fields=("role",)), profile=profile)[
        "mass_assignment_to_admin"
    ]["field.request.privilege"]
    assert recorded.status == "supported"
    assert recorded.reason_code == "FIELD_RECORDED"
    assert "does not establish acceptance" in recorded.limitations[0]


def test_any_configured_privilege_field_can_supply_field_metadata():
    profile = {"register_path": "/register",
               "privilege_values": {"isAdmin": True, "role": "admin"}}
    part = _contracts(_observation("/register", "POST", "har",
                                   request_fields=("role",)), profile=profile)[
        "mass_assignment_to_admin"
    ]["field.request.privilege"]
    assert part.status == "supported"


def test_missing_response_field_does_not_claim_field_absence():
    profile = {"idor_workflow": {"object_path": "/items/{item_id}",
                                  "owner_id_path": "item.owner.id"}}
    part = _contracts(_observation("/items/123", "GET", "har"), profile=profile)[
        "multi_session_idor_read"
    ]["field.response.owner"]
    assert part.status == "missing"
    assert part.reason_code == "FIELD_NOT_REPRESENTED"
    assert "does not prove absence" in part.limitations[0]


def test_conflicting_route_metadata_is_reported_with_its_observation():
    profile = {"register_path": "/register"}
    part = _contracts(_observation("/register", "POST", "openapi",
                                   route_template="/other"), profile=profile)[
        "mass_assignment_to_admin"
    ]["operation.register"]
    assert part.status == "conflicting"
    assert part.reason_code == "CONFLICTING_ROUTE_METADATA"
    assert part.evidence_ids


def test_multiple_origins_do_not_combine_into_one_workflow():
    register = _observation("/register", "POST")
    other = observation_from_finding({
        "finding_id": "F-002", "type": "endpoint", "source": "openapi",
        "value": "https://other.example/login", "detail": {"method": "POST"},
    })
    profile = {"register_path": "/register", "login_path": "/login"}
    part = _contracts(register, other, profile=profile)["mass_assignment_to_admin"]["operation.register"]
    assert part.reason_code == "TARGET_ORIGIN_UNRESOLVED"
    assert part.evidence_ids == ()


def test_generic_profile_exposes_operations_without_claiming_contract_readiness():
    inventory = build_operation_inventory([_observation("/register", "POST")])
    readiness = assess_contract_readiness(inventory)
    assert readiness.operations == inventory.operations
    assert all(contract.contract_id for contract in readiness.contracts)
    assert all(part.reason_code == "PROFILE_ROUTE_UNAVAILABLE"
               for contract in readiness.contracts
               for part in contract.prerequisites if part.prerequisite_id == "operation.register")


def test_offline_readiness_is_order_independent_and_makes_no_requests(monkeypatch):
    def reject_socket(*args, **kwargs):
        raise AssertionError("offline assessment must not create a socket")

    monkeypatch.setattr(socket, "socket", reject_socket)
    observations = [
        _observation("/register", "POST", "openapi", "F-001"),
        _observation("/login", "POST", "har", "F-002"),
    ]
    profile = {"register_path": "/register", "login_path": "/login"}
    first = assess_contract_readiness(build_operation_inventory(observations), profile)
    second = assess_contract_readiness(build_operation_inventory(list(reversed(observations))), profile)
    assert asdict(first) == asdict(second)
