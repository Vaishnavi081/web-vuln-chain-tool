import json

import pytest
import requests

from config.scope import ScopeContract
from reasoning.hypothesis import Hypothesis
from web_chain_cli.candidate_execution import (
    approve_tier_a_candidate_step, candidate_to_hypothesis,
    prepare_tier_a_auto_approval,
)
from web_chain_cli.candidate_tests import REVIEW_TIER_POLICY_VERSION
from validation.saved_response import (
    ReplayMiss, SavedResponse, SavedResponseRecorder, SavedResponseSource,
)
from validation.validator import validate_hypothesis


def tier_a_hypothesis(scope, candidate_id="CT-saved-response-fixture"):
    step = {
        "step_id": "S1", "method": "GET", "path": "/account/status",
        "headers": None, "params": None, "body": None, "body_format": None,
        "expect": {"status": 200},
        "confirm": {"json_equals": {"data.ready": True}},
    }
    candidate = {
        "candidate_id": candidate_id,
        "class": "basket_idor",
        "claim": "The fixture account status reports ready.",
        "capability_proposed": {"object_type": "account", "identity": "", "name": "ready"},
        "review_tier": "A",
        "review_tier_reasons": ["strong_in_scope_recipe_with_bound_variables_and_no_declared_gaps"],
        "review_gate": {"recipe_ready_for_validation_review": True},
        "recipe_complete": True, "recipe_scoped": True, "recipe_strength": "strong",
        "recipe_issues": [], "evidence_issues": [], "missing_evidence": [],
        "validation_recipe": {"steps": [step]},
    }
    value = candidate_to_hypothesis(candidate)
    events = []
    assert prepare_tier_a_auto_approval(
        candidate, value, "http://fixture.invalid", scope,
        REVIEW_TIER_POLICY_VERSION, events,
    ) is True

    def approve(current, step_index, current_step):
        return approve_tier_a_candidate_step(
            current, step_index, current_step, "http://fixture.invalid", events, scope,
        )
    return value, approve


def fake_json_response(prepared_request):
    response = requests.Response()
    response.status_code = 200
    response.headers["Content-Type"] = "application/json"
    response._content = b'{"data":{"ready":true,"ignored":"not projected"}}'
    response.url = prepared_request.url
    response.request = prepared_request
    return response


def test_tier_a_capture_then_saved_response_replay_matches_live_with_no_replay_requests(monkeypatch):
    network_calls = []

    def fake_adapter_send(_adapter, prepared_request, **_kwargs):
        network_calls.append(prepared_request.url)
        return fake_json_response(prepared_request)

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", fake_adapter_send)
    live_scope = ScopeContract.for_target("http://fixture.invalid")
    recorder = SavedResponseRecorder("CT-saved-response-fixture", source="live:fixture-run")
    live, live_approve = tier_a_hypothesis(live_scope)

    live_result = validate_hypothesis(
        live, "http://fixture.invalid", scope=live_scope,
        approve_step=live_approve,
        saved_response_recorder=recorder,
    )

    assert live_result is True
    assert live.status == "confirmed"
    assert len(network_calls) == 1
    assert len(recorder.records) == 1
    saved = recorder.records[0]
    assert saved.step_id == "S1"
    assert saved.json_subset == {"data": {"ready": True}}
    assert "ignored" not in json.dumps(saved.json_subset)

    replay_scope = ScopeContract.for_target("http://fixture.invalid")
    replay, replay_approve = tier_a_hypothesis(replay_scope)
    calls_before_replay = len(network_calls)
    replay_result = validate_hypothesis(
        replay, "http://fixture.invalid", scope=replay_scope,
        approve_step=replay_approve,
        response_source=SavedResponseSource(replay.candidate_id, recorder.records),
    )

    assert replay_result is True
    assert replay.status == live.status == "confirmed"
    assert len(network_calls) - calls_before_replay == 0


def test_saved_response_replay_miss_is_explicit_and_never_falls_back(monkeypatch):
    network_calls = []

    def forbidden_network(*_args, **_kwargs):
        network_calls.append("called")
        raise AssertionError("saved replay must not call the live transport")

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", forbidden_network)
    scope = ScopeContract.for_target("http://fixture.invalid")
    current, approve = tier_a_hypothesis(scope)

    with pytest.raises(ReplayMiss, match="CT-saved-response-fixture.*S1"):
        validate_hypothesis(
            current, "http://fixture.invalid", scope=scope,
            approve_step=approve,
            response_source=SavedResponseSource(current.candidate_id, []),
        )

    assert network_calls == []


def test_saved_response_records_round_trip_and_capture_requires_review_approval(monkeypatch):
    response = fake_json_response(requests.Request("GET", "http://fixture.invalid/account/status").prepare())
    recorder = SavedResponseRecorder("CT-saved-response-fixture", source="fixture:account-status")
    scope = ScopeContract.for_target("http://fixture.invalid")
    candidate, _ = tier_a_hypothesis(scope)
    record = recorder.capture("S1", response, candidate.steps[0])
    assert isinstance(record, SavedResponse)
    assert SavedResponse.from_dict(record.to_dict()) == record

    network_calls = []

    def fake_adapter_send(_adapter, prepared_request, **_kwargs):
        network_calls.append(prepared_request.url)
        return fake_json_response(prepared_request)

    monkeypatch.setattr("requests.adapters.HTTPAdapter.send", fake_adapter_send)
    live_scope = ScopeContract.for_target("http://fixture.invalid")
    unreviewed_recorder = SavedResponseRecorder(
        "CT-saved-response-fixture", source="live:unreviewed-run",
    )
    unreviewed, unreviewed_approve = tier_a_hypothesis(live_scope)
    unreviewed.human_review = {}
    validate_hypothesis(
        unreviewed, "http://fixture.invalid", scope=live_scope,
        approve_step=unreviewed_approve,
        saved_response_recorder=unreviewed_recorder,
    )
    assert len(network_calls) == 1
    assert unreviewed_recorder.records == []
