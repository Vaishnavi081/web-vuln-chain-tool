"""Groq OpenAI-compatible adapter for structured semantic discovery."""

from __future__ import annotations

import time

import requests

from ai.providers.base import LLMProvider, ProviderCompletion, ProviderError
from config.redaction import redact_sensitive_text


class GroqProvider(LLMProvider):
    provider_name = "groq"
    endpoint = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, *, api_key: str, model: str, timeout_seconds: int = 90,
                 retries: int = 0, session=requests):
        if not api_key:
            raise ProviderError("missing_api_key", "GROQ_API_KEY is not configured")
        self.api_key = api_key
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.retries = retries
        self.session = session

    def complete(self, *, system_prompt: str, user_prompt: str, max_tokens: int,
                 response_schema: dict | None = None) -> ProviderCompletion:
        response_format: dict[str, object] = {"type": "json_object"}
        if response_schema and self.model in {"openai/gpt-oss-20b", "openai/gpt-oss-120b"}:
            response_format = {
                "type": "json_schema",
                "json_schema": {"name": "semantic_discovery", "strict": True,
                                 "schema": response_schema},
            }
        payload: dict[str, object] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": 0,
            "response_format": response_format,
        }
        if self.model.startswith("openai/gpt-oss"):
            payload["reasoning_effort"] = "low"
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                response = self.session.post(
                    self.endpoint,
                    json=payload,
                    headers={"Content-Type": "application/json",
                             "Authorization": f"Bearer {self.api_key}"},
                    timeout=self.timeout_seconds,
                )
                if response.status_code == 429 or response.status_code >= 500:
                    raise ProviderError("transient_http_error", f"Groq returned HTTP {response.status_code}")
                try:
                    data = response.json()
                except (TypeError, ValueError) as exc:
                    raise ProviderError("malformed_response", "Groq returned non-JSON data") from exc
                if response.status_code >= 400 or "error" in data:
                    error = data.get("error", {}) if isinstance(data, dict) else {}
                    message = error.get("message", f"Groq returned HTTP {response.status_code}")
                    raise ProviderError("api_error", redact_sensitive_text(message, limit=320))
                choices = data.get("choices", []) if isinstance(data, dict) else []
                content = choices[0].get("message", {}).get("content") if choices else None
                if not isinstance(content, str) or not content.strip():
                    raise ProviderError("empty_response", "Groq response did not contain message content")
                return ProviderCompletion(
                    content.strip(), self.provider_name, self.model,
                    (getattr(response, "headers", None) or {}).get("x-request-id"),
                    str(choices[0].get("finish_reason")) if choices and choices[0].get("finish_reason") else None,
                )
            except ProviderError as exc:
                last_error = exc
                if exc.code not in {"transient_http_error"} or attempt >= self.retries:
                    raise
            except requests.RequestException as exc:
                last_error = exc
                if attempt >= self.retries:
                    raise ProviderError("network_error", redact_sensitive_text(exc, limit=320)) from exc
            if attempt < self.retries:
                time.sleep(2 ** attempt)
        raise ProviderError("provider_error", redact_sensitive_text(last_error, limit=320))
