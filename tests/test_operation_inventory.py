"""Offline evidence records preserve operation and provenance distinctions."""

from dataclasses import asdict, replace

import pytest

from evidence.records import (
    ObservationContext, build_operation_inventory, observation_from_finding,
)


def _finding(source, finding_id, method, *, request_fields=(), response_fields=()):
    return {
        "type": "endpoint", "value": "https://app.example/items?token=private-value",
        "source": source, "finding_id": finding_id,
        "detail": {"method": method, "content_type": "application/json; charset=utf-8",
                   "body_fields": list(request_fields),
                   "response_json_paths": list(response_fields)},
        "response_context": {"status": 200, "media_type": "application/json"},
        "body": "private-response-body", "headers": {"Authorization": "Bearer private-token"},
    }


def test_finding_adapter_keeps_metadata_and_omits_raw_values():
    observation = observation_from_finding(
        _finding("katana", "F-001", "GET", response_fields=("item.id",)),
    )
    assert observation.origin == "https://app.example"
    assert observation.observed_route == "/items"
    assert observation.route_template == "/items"
    assert observation.method == "GET"
    assert observation.response_fields == ("item.id",)
    assert observation.request_media_type == "application/json"
    assert observation.response_media_type == "application/json"
    assert observation.observation_mode == "scanner_output"
    assert observation.verification_state == "reported"
    assert "response_fields" in observation.evidence_kinds
    serialized = str(asdict(observation))
    assert "private-value" not in serialized
    assert "private-response-body" not in serialized
    assert "private-token" not in serialized


def test_katana_derived_html_routes_keep_scanner_provenance():
    finding = _finding("katana_html", "F-HTML", "POST", request_fields=("handle",))

    observation = observation_from_finding(finding)

    assert observation.source == "katana_html"
    assert observation.observation_mode == "scanner_output"
    assert observation.verification_state == "reported"


def test_inventory_separates_methods_and_retains_field_provenance():
    get_observation = observation_from_finding(
        _finding("katana", "F-001", "GET", response_fields=("item.id",)),
    )
    richer_get = observation_from_finding(
        _finding("openapi", "F-002", "GET", request_fields=("filter",),
                 response_fields=("item.owner",)),
    )
    post_observation = observation_from_finding(
        _finding("katana", "F-003", "POST", request_fields=("label",)),
    )

    inventory = build_operation_inventory([get_observation, richer_get, post_observation])

    assert len(inventory.operations) == 2
    get_operation = next(item for item in inventory.operations if item.method == "GET")
    assert set(get_operation.observation_ids) == {
        get_observation.observation_id, richer_get.observation_id,
    }
    assert {item.name: item.observation_ids for item in get_operation.response_field_support} == {
        "item.id": (get_observation.observation_id,),
        "item.owner": (richer_get.observation_id,),
    }
    assert [(item.name, item.observation_ids) for item in get_operation.request_field_support] == [
        ("filter", (richer_get.observation_id,)),
    ]
    assert richer_get.observation_mode == "imported_documentation"
    assert richer_get.verification_state == "documented"
    post_operation = next(item for item in inventory.operations if item.method == "POST")
    assert [(item.name, item.observation_ids) for item in post_operation.request_field_support] == [
        ("label", (post_observation.observation_id,)),
    ]


def test_inventory_keeps_separate_session_references():
    base = observation_from_finding(_finding("katana", "F-001", "GET"))
    owner = replace(base, observation_id="EO-owner", principal_ref="P-owner",
                    session_ref="S-owner")
    actor = replace(base, observation_id="EO-actor", principal_ref="P-actor",
                    session_ref="S-actor")

    inventory = build_operation_inventory([owner, actor])

    assert len(inventory.operations) == 1
    assert set(inventory.operations[0].contexts) == {
        ObservationContext("EO-owner", "P-owner", "S-owner"),
        ObservationContext("EO-actor", "P-actor", "S-actor"),
    }


def test_unknown_method_remains_unresolved():
    observation = observation_from_finding(_finding("katana", "F-001", None))
    inventory = build_operation_inventory([observation])
    assert inventory.operations == ()
    assert inventory.unresolved_observation_ids == (observation.observation_id,)


def test_default_port_and_trailing_dot_share_origin_without_rewriting_path():
    first = _finding("katana", "F-001", "GET")
    first["value"] = "https://APP.example.:443/a%2Fb//item"
    second = _finding("openapi", "F-002", "GET")
    second["value"] = "https://app.example/a%2Fb//item"
    observations = [observation_from_finding(first), observation_from_finding(second)]

    assert {item.origin for item in observations} == {"https://app.example"}
    assert {item.observed_route for item in observations} == {"/a%2Fb//item"}
    assert len(build_operation_inventory(observations).operations) == 1


def test_idn_and_ipv6_origins_are_canonicalized():
    idn = _finding("katana", "F-001", "GET")
    idn["value"] = "https://Bücher.example:443/items"
    ipv6 = _finding("katana", "F-002", "GET")
    ipv6["value"] = "http://[2001:0db8::1]:80/items"

    assert observation_from_finding(idn).origin == "https://xn--bcher-kva.example"
    assert observation_from_finding(ipv6).origin == "http://[2001:db8::1]"


def test_explicit_template_and_original_finding_reference_are_distinct():
    finding = _finding("openapi", "F-001", "GET")
    finding["value"] = "https://app.example/users/123456/orders"
    finding["detail"]["route_template"] = "/users/{user_id}/orders"
    observation = observation_from_finding(finding)

    assert observation.source_reference == "F-001"
    assert observation.observed_route == "/users/{identifier}/orders"
    assert observation.route_template == "/users/{user_id}/orders"
    assert observation.route_template_issue is None
    assert build_operation_inventory([observation]).operations[0].route_template == "/users/{user_id}/orders"


def test_supplied_numeric_template_gets_the_same_privacy_reduction():
    finding = _finding("openapi", "F-001", "GET")
    finding["value"] = "https://app.example/users/123456/orders"
    finding["detail"]["route_template"] = "/users/123456/orders"
    observation = observation_from_finding(finding)
    assert observation.route_template == "/users/{identifier}/orders"


@pytest.mark.parametrize("template", [
    "//other.example/users", "/users/abc\\def", "/users/abc\ndef",
    "/users/%ZZ", "/users/../admin", "/users/{bad-name}",
])
def test_invalid_supplied_template_is_marked_unresolved(template):
    finding = _finding("openapi", "F-001", "GET")
    finding["detail"]["route_template"] = template
    observation = observation_from_finding(finding)
    assert observation.route_template is None
    assert observation.route_template_issue == "invalid_supplied_template"
    assert observation.observation_id in build_operation_inventory([observation]).unresolved_observation_ids


def test_supplied_template_for_a_different_route_is_not_bound():
    finding = _finding("openapi", "F-001", "GET")
    finding["detail"]["route_template"] = "/accounts/{account_id}"
    observation = observation_from_finding(finding)
    assert observation.route_template is None
    assert observation.route_template_issue == "template_does_not_match_observed_route"


def test_observation_id_is_stable_for_reimport_and_changes_with_richer_metadata():
    finding = _finding("katana", "F-001", "GET")
    first = observation_from_finding(finding)
    assert observation_from_finding(dict(finding)).observation_id == first.observation_id
    richer = _finding("katana", "F-001", "GET", response_fields=("item.id",))
    assert observation_from_finding(richer).observation_id != first.observation_id
    other_source = _finding("openapi", "F-001", "GET")
    assert observation_from_finding(other_source).observation_id != first.observation_id
    other_reference = _finding("katana", "F-002", "GET")
    assert observation_from_finding(other_reference).observation_id != first.observation_id
    unreferenced = _finding("katana", None, "GET")
    independent_unreferenced = _finding("katana", None, "GET")
    assert observation_from_finding(unreferenced).observation_id == observation_from_finding(
        independent_unreferenced
    ).observation_id
    assert len(build_operation_inventory([
        observation_from_finding(unreferenced),
        observation_from_finding(independent_unreferenced),
    ]).observations) == 1


def test_invalid_context_references_and_reused_ids_are_rejected():
    base = observation_from_finding(_finding("katana", "F-001", "GET"))
    with pytest.raises(ValueError, match="principal_ref"):
        replace(base, principal_ref="alice@example.test")
    with pytest.raises(ValueError, match="principal_ref"):
        replace(base, principal_ref=123)
    with pytest.raises(ValueError, match="session_ref"):
        replace(base, session_ref="Bearer private-token")
    with pytest.raises(ValueError, match="principal_ref"):
        ObservationContext("EO-direct", "alice@example.test", None)
    with pytest.raises(ValueError, match="session_ref"):
        ObservationContext("EO-direct", None, "Bearer private-token")
    with pytest.raises(ValueError, match="conflicting observation IDs"):
        build_operation_inventory([base, replace(base, response_status=403)])
