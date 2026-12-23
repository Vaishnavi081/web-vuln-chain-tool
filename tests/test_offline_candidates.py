"""Profile-independent proposals remain evidence-linked and non-executable."""

from dataclasses import asdict
import socket

from evidence.candidates import analyze_offline_candidates, generate_offline_candidates
from evidence.diagnostics import assess_contract_readiness
from evidence.records import build_operation_inventory, observation_from_finding


def _observation(reference, route, method, *, request=(), response=(), origin="app.example"):
    return observation_from_finding({
        "finding_id": reference, "type": "endpoint", "source": "openapi",
        "value": f"https://{origin}{route}",
        "detail": {"method": method, "body_fields": list(request),
                   "response_json_paths": list(response)},
    })


def _generate(observations):
    inventory = build_operation_inventory(observations)
    return generate_offline_candidates(inventory, assess_contract_readiness(inventory))


def _analyze(observations):
    inventory = build_operation_inventory(observations)
    return analyze_offline_candidates(inventory, assess_contract_readiness(inventory))


def test_candidate_can_be_proposed_without_application_profile():
    register = _observation("F-001", "/accounts", "POST",
                            request=("email", "password", "role"))
    login = _observation("F-002", "/sessions", "POST",
                         request=("email", "password"))
    proposals = _generate([register, login])

    assert len(proposals) == 1
    candidate = proposals[0]
    assert candidate.family == "mass_assignment_to_admin"
    assert candidate.status == "incomplete"
    assert candidate.observation_ids == tuple(sorted((register.observation_id, login.observation_id)))
    assert "effect.final_confirmation" in candidate.missing_prerequisites
    assert "FINAL_EFFECT_UNVERIFIED" in candidate.reason_codes
    assert "steps" not in asdict(candidate)
    assert candidate.uncertainty == "structural_only"
    assert candidate.validation_eligible is False
    assert {signal.value for signal in candidate.trigger_signals} >= {"email", "password", "role"}
    assert all(set(signal.observation_ids) <= set(candidate.observation_ids)
               for signal in candidate.trigger_signals)
    assert "the two operations belong to one account workflow" in candidate.assumptions
    assert "registration actually accepts a privilege-changing input" in candidate.missing_semantic_evidence


def test_object_metadata_can_propose_incomplete_idor_relationship():
    create = _observation("F-010", "/items", "POST", response=("item.id",))
    read = _observation("F-011", "/items/{item_id}", "GET",
                        response=("item.owner.id",))
    candidate, = _generate([create, read])
    assert candidate.family == "multi_session_idor_read"
    assert "relationship.distinct_principals" in candidate.missing_prerequisites
    assert candidate.status == "incomplete"


def test_unrelated_origins_and_weak_field_signals_do_not_form_candidates():
    register = _observation("F-001", "/accounts", "POST",
                            request=("email", "password", "role"))
    other_origin_login = _observation("F-002", "/sessions", "POST",
                                      request=("email", "password"), origin="other.example")
    assert _generate([register, other_origin_login]) == ()
    assert _generate([_observation("F-003", "/accounts", "POST",
                                   request=("email", "password"))]) == ()


def test_privilege_abstention_distinguishes_absent_metadata_from_unrecognized_fields():
    nested_register = _observation(
        "F-020", "/members/enroll", "POST",
        request=("handle", "passphrase", "membership.access"),
    )
    login = _observation("F-021", "/identity/sessions", "POST",
                         request=("handle", "passphrase"))
    nested_analysis = _analyze([nested_register, login])

    assert nested_analysis.proposals == ()
    assert any("PRIVILEGE_SIGNAL_UNRECOGNIZED" in item.reason_codes
               for item in nested_analysis.rejections)
    assert all("PRIVILEGE_FIELD_ABSENT" not in item.reason_codes
               for item in nested_analysis.rejections)

    empty_register = _observation("F-022", "/members/enroll", "POST")
    absent_analysis = _analyze([empty_register, login])

    assert absent_analysis.proposals == ()
    assert any("PRIVILEGE_FIELD_ABSENT" in item.reason_codes
               for item in absent_analysis.rejections)


def test_candidates_are_stable_offline_and_reject_mismatched_readiness(monkeypatch):
    observations = [
        _observation("F-001", "/accounts", "POST", request=("email", "password", "role")),
        _observation("F-002", "/sessions", "POST", request=("email", "password")),
    ]

    def reject_socket(*args, **kwargs):
        raise AssertionError("candidate generation must remain offline")

    monkeypatch.setattr(socket, "socket", reject_socket)
    assert _generate(observations) == _generate(list(reversed(observations)))
    inventory = build_operation_inventory(observations)
    other_inventory = build_operation_inventory(observations[:1])
    import pytest
    with pytest.raises(ValueError, match="same operations"):
        generate_offline_candidates(inventory, assess_contract_readiness(other_inventory))


def test_declared_semantics_support_renamed_fields_but_cannot_validate():
    def finding(reference, route, role, fields, semantics):
        return observation_from_finding({
            "finding_id": reference, "type": "endpoint", "source": "openapi",
            "value": "https://app.example" + route,
            "detail": {"method": "POST", "body_fields": fields,
                       "operation_role": role, "field_semantics": semantics},
        })

    register = finding("F-101", "/profiles", "registration",
                       ["contactKey", "secretCode", "accessTier"],
                       {"contactKey": "identity", "secretCode": "credential",
                        "accessTier": "privilege"})
    login = finding("F-102", "/identity", "authentication",
                    ["contactKey", "secretCode"],
                    {"contactKey": "identity", "secretCode": "credential"})
    candidate, = _generate([register, login])
    assert candidate.uncertainty == "semantic_suggested"
    assert candidate.validation_eligible is False
    assert {signal.kind for signal in candidate.trigger_signals} == {
        "declared_field_semantics", "declared_operation_role"}


def test_conflicting_roles_reject_field_coincidence_with_reasons():
    register = _observation("F-111", "/accounts", "POST",
                            request=("email", "password", "role"))
    wrong_login = observation_from_finding({
        "finding_id": "F-112", "type": "endpoint", "source": "openapi",
        "value": "https://app.example/admin/config", "detail": {
            "method": "POST", "body_fields": ["email", "password"],
            "operation_role": "privileged_access"},
    })
    analysis = _analyze([register, wrong_login])
    assert analysis.proposals == ()
    assert any("CONFLICTING_OPERATION_ROLE" in item.reason_codes
               and item.uncertainty == "conflicting_evidence"
               for item in analysis.rejections)


def test_rejections_distinguish_conflicting_metadata_and_outside_scope():
    conflicting = observation_from_finding({
        "finding_id": "F-121", "type": "endpoint", "source": "openapi",
        "value": "https://app.example/accounts", "detail": {
            "method": "POST", "route_template": "/different"},
    })
    unsupported = _observation("F-122", "/accounts", "PATCH", request=("email",))
    analysis = _analyze([conflicting, unsupported])
    assert analysis.proposals == ()
    assert {(item.reason_codes[0], item.uncertainty) for item in analysis.rejections} == {
        ("CONFLICTING_ROUTE_METADATA", "conflicting_evidence"),
        ("OUTSIDE_SUPPORTED_METHOD_SCOPE", "outside_scope"),
    }
