import json
from unittest.mock import MagicMock


def test_groq_retries_without_json_mode_after_failed_generation(monkeypatch):
    from reasoning import llm_client

    monkeypatch.setattr(llm_client, "GROQ_API_KEY", "test-key")
    first = MagicMock(status_code=400)
    first.json.return_value = {
        "error": {"message": "Failed to validate JSON. Please adjust your prompt.",
                   "failed_generation": "not json"}
    }
    second = MagicMock(status_code=200)
    second.json.return_value = {
        "choices": [{"message": {"content": json.dumps({"ok": True})}}]
    }
    payloads = []
    post = MagicMock(side_effect=lambda *args, **kwargs: (
        payloads.append(dict(kwargs["json"])) or (first if len(payloads) == 1 else second)
    ))
    monkeypatch.setattr(llm_client.requests, "post", post)

    result = llm_client._call_groq("return JSON", 32, "JSON only", retries=0,
                                   model="openai/gpt-oss-20b")
    assert json.loads(result) == {"ok": True}
    assert post.call_count == 2
    assert "response_format" in payloads[0]
    assert "response_format" not in payloads[1]
    assert payloads[0]["reasoning_effort"] == "low"


def test_groq_honors_retry_after_without_losing_authentication(monkeypatch):
    from reasoning import llm_client

    monkeypatch.setattr(llm_client, "GROQ_API_KEY", "test-key")
    limited = MagicMock(status_code=429, headers={
        "x-ratelimit-remaining-requests": "1", "retry-after": "7"
    })
    limited.json.return_value = {"error": {"message": "rate limited"}}
    success = MagicMock(status_code=200)
    success.json.return_value = {"choices": [{"message": {"content": '{"ok":true}'}}]}
    payloads = []
    post = MagicMock(side_effect=lambda *args, **kwargs: (
        payloads.append(dict(kwargs)) or (limited if len(payloads) == 1 else success)
    ))
    monkeypatch.setattr(llm_client.requests, "post", post)
    sleep = MagicMock()
    monkeypatch.setattr(llm_client.time, "sleep", sleep)

    assert llm_client._call_groq("return JSON", 32, "JSON only", retries=1,
                                 model="openai/gpt-oss-20b") == '{"ok":true}'
    sleep.assert_called_once_with(7)
    assert payloads[1]["headers"]["Authorization"] == "Bearer test-key"
