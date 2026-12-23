import json
from pathlib import Path

import pytest
import requests

from ai.config import AIConfig
from ai.providers.base import ProviderError
from ai.providers.gemini import GeminiProvider
from ai.providers.groq import GroqProvider
from ai.reasoning import run_semantic_discovery
from evidence.passive_dependencies import infer_passive_dependencies_from_har


_ROOT = Path(__file__).resolve().parents[1]
_HAR = _ROOT / "data/discovery_engine_v2_1/development/unique_response_to_path.har"


class FakeResponse:
    def __init__(self, status_code=200, payload=None, *, json_error=None, headers=None):
        self.status_code = status_code
        self.payload = payload
        self.json_error = json_error
        self.headers = headers or {}

    def json(self):
        if self.json_error:
            raise self.json_error
        return self.payload


class FakeSession:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def post(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _providers(session):
    return [
        GeminiProvider(api_key="fixture-key", model="fixture-gemini", retries=0, session=session),
        GroqProvider(api_key="fixture-key", model="fixture-groq", retries=0, session=session),
    ]


@pytest.mark.parametrize("provider_type", [GeminiProvider, GroqProvider])
def test_provider_configuration_failure_is_reported_without_request(provider_type):
    with pytest.raises(ProviderError, match="API_KEY"):
        provider_type(api_key="", model="fixture-model", retries=0, session=FakeSession(None))


@pytest.mark.parametrize("provider_index", [0, 1], ids=["gemini", "groq"])
@pytest.mark.parametrize("failure", [
    requests.Timeout("fixture timeout"),
    FakeResponse(429, {"error": {"message": "rate limited"}}),
    FakeResponse(503, {"error": {"message": "provider unavailable"}}),
    FakeResponse(502, json_error=ValueError("invalid JSON")),
    FakeResponse(200, json_error=ValueError("invalid JSON")),
    FakeResponse(200, {}),
])
def test_provider_adapters_classify_timeout_rate_limit_provider_and_malformed_failures(
        provider_index, failure):
    session = FakeSession(failure)
    provider = _providers(session)[provider_index]

    with pytest.raises(ProviderError):
        provider.complete(system_prompt="system", user_prompt="safe evidence",
                          max_tokens=128, response_schema={"type": "object"})
    assert len(session.calls) == 1


@pytest.mark.parametrize("provider_index", [0, 1], ids=["gemini", "groq"])
def test_provider_error_diagnostic_redacts_sensitive_provider_text(provider_index):
    response = FakeResponse(401, {"error": {"message": "api_key=secret-fixture-value"}})
    provider = _providers(FakeSession(response))[provider_index]

    with pytest.raises(ProviderError) as caught:
        provider.complete(system_prompt="system", user_prompt="safe evidence", max_tokens=128)

    assert "secret-fixture-value" not in str(caught.value)


@pytest.mark.parametrize("provider_index", [0, 1], ids=["gemini", "groq"])
def test_full_reasoner_invalid_provider_json_is_recorded_and_preserves_baseline(provider_index):
    result = infer_passive_dependencies_from_har(_HAR, "https://app.example.test")
    before = result
    if provider_index == 0:
        payload = {"candidates": [{"content": {"parts": [{"text": "not json"}]}}]}
        config = AIConfig(enabled=True, provider="gemini", model="fixture-gemini",
                          api_key="fixture-key")
    else:
        payload = {"choices": [{"message": {"content": "not json"}}]}
        config = AIConfig(enabled=True, provider="groq", model="fixture-groq", api_key="fixture-key")
    provider = _providers(FakeSession(FakeResponse(200, payload)))[provider_index]

    output = run_semantic_discovery(result, config=config, provider=provider)

    assert output.status == "invalid_response"
    assert output.error_code == "INVALID_JSON"
    assert output.output_char_count == len("not json")
    assert output.proposals == ()
    assert output.structurally_valid_proposals == ()
    assert result == before
    assert result.dependency_candidates == infer_passive_dependencies_from_har(
        _HAR, "https://app.example.test"
    ).dependency_candidates


@pytest.mark.parametrize("provider_index", [0, 1], ids=["gemini", "groq"])
def test_full_reasoner_invalid_schema_is_recorded_and_preserves_baseline(provider_index):
    result = infer_passive_dependencies_from_har(_HAR, "https://app.example.test")
    before = result
    invalid_output = json.dumps({"proposals": [{
        "proposal_id": "AI-P-bad",
        "relationship_type": "workflow_dependency",
        "source_operation_ids": [],
        "target_operation_ids": ["OP-target"],
        "evidence_refs": ["EO-target"],
        "explanation": "A bounded fixture proposal.",
        "assumptions": [],
        "missing_evidence": [],
        "uncertainty": "unknown",
    }]})
    if provider_index == 0:
        payload = {"candidates": [{"content": {"parts": [{"text": invalid_output}]}}]}
        config = AIConfig(enabled=True, provider="gemini", model="fixture-gemini",
                          api_key="fixture-key")
    else:
        payload = {"choices": [{"message": {"content": invalid_output}}]}
        config = AIConfig(enabled=True, provider="groq", model="fixture-groq", api_key="fixture-key")
    provider = _providers(FakeSession(FakeResponse(200, payload)))[provider_index]

    output = run_semantic_discovery(result, config=config, provider=provider)

    assert output.status == "invalid_response"
    assert output.error_code == "INVALID_ID_LIST"
    assert output.proposals == ()
    assert result == before


@pytest.mark.parametrize("provider_index", [0, 1], ids=["gemini", "groq"])
def test_full_reasoner_timeout_is_isolated_from_deterministic_result(provider_index):
    result = infer_passive_dependencies_from_har(_HAR, "https://app.example.test")
    before = result
    provider = _providers(FakeSession(requests.Timeout("fixture timeout")))[provider_index]
    config = AIConfig(
        enabled=True,
        provider="gemini" if provider_index == 0 else "groq",
        model="fixture-model",
        api_key="fixture-key",
    )

    output = run_semantic_discovery(result, config=config, provider=provider)

    assert output.status == "model_unavailable"
    assert output.error_code == "network_error"
    assert output.proposals == ()
    assert result == before


@pytest.mark.parametrize("provider_index", [0, 1], ids=["gemini", "groq"])
def test_full_reasoner_valid_provider_response_reaches_verifier(provider_index):
    result = infer_passive_dependencies_from_har(_HAR, "https://app.example.test")
    edge = result.dependency_candidates[0]
    output_json = json.dumps({"proposals": [{
        "proposal_id": "AI-P004",
        "relationship_type": "workflow_dependency",
        "source_operation_ids": [edge.producer_operation_id],
        "target_operation_ids": [edge.consumer_operation_id],
        "evidence_refs": [edge.producer_observation_id, edge.consumer_observation_id],
        "dependency_candidate_ids": [edge.dependency_id],
        "explanation": "A producer-consumer workflow dependency may connect these operations.",
        "assumptions": [],
        "missing_evidence": ["Application-level resource identity."],
        "uncertainty": "medium",
    }]})
    if provider_index == 0:
        payload = {"candidates": [{"content": {"parts": [{"text": output_json}]}}]}
        config = AIConfig(enabled=True, provider="gemini", model="fixture-gemini",
                          api_key="fixture-key")
    else:
        payload = {"choices": [{"message": {"content": output_json}}]}
        config = AIConfig(enabled=True, provider="groq", model="fixture-groq", api_key="fixture-key")
    provider = _providers(FakeSession(FakeResponse(200, payload)))[provider_index]

    output = run_semantic_discovery(result, config=config, provider=provider)

    assert output.status == "completed"
    assert output.verifications[0].structural_status == "structurally_valid"
    assert output.verifications[0].evidence_support_status == "supported"
    assert output.verifications[0].classification == "inferred"
