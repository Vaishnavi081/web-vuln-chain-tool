"""Opt-in provider compatibility smoke tests. Excluded from ordinary CI runs."""

import os

import pytest

from ai.config import config_from_env
from ai.reasoning import _provider_for_config


@pytest.mark.skipif(os.getenv("RUN_AI_LIVE_SMOKE") != "1", reason="requires opt-in live API access")
@pytest.mark.parametrize("provider_name", ["gemini", "groq"])
def test_live_structured_response(provider_name):
    config = config_from_env(provider_override=provider_name)
    if not config.api_key:
        pytest.skip(f"{provider_name} credentials are unavailable")
    provider = _provider_for_config(config)
    response = provider.complete(
        system_prompt="Return a JSON object with ok set to true.",
        user_prompt="Reply with {\"ok\": true}.",
        max_tokens=128,
        response_schema={
            "type": "object", "properties": {"ok": {"type": "boolean"}},
            "required": ["ok"], "additionalProperties": False,
        },
    )
    assert response.provider == provider_name
    assert '"ok"' in response.text
