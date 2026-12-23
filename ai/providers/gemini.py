"""Google Gemini adapter for structured semantic discovery."""

from __future__ import annotations

import time

import requests

from ai.providers.base import LLMProvider, ProviderCompletion, ProviderError
from config.redaction import redact_sensitive_text


class GeminiProvider(LLMProvider):
    provider_name = "gemini"

    def __init__(self, *, api_key: str, model: str, timeout_seconds: int = 90,
                 retries: int = 0, session=requests):
        if not api_key:
            raise ProviderError("missing_api_key", "GEMINI_API_KEY is not configured")
        self.api_key = api_key
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.retries = retries
        self.session = session

    @staticmethod
    def _extract_text(data: dict) -> str:
        for candidate in data.get("candidates", []):
            parts = candidate.get("content", {}).get("parts", [])
            for part in parts:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    return part["text"].strip()
        feedback = data.get("promptFeedback") if isinstance(data, dict) else None
        if isinstance(feedback, dict) and feedback.get("blockReason"):
            raise ProviderError("safety_block", f"Gemini blocked the prompt: {feedback['blockReason']}")
        raise ProviderError("empty_response", "Gemini response did not contain text")

    def complete(self, *, system_prompt: str, user_prompt: str, max_tokens: int,
                 response_schema: dict | None = None) -> ProviderCompletion:
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent"
        )
        generation_config: dict[str, object] = {
            "maxOutputTokens": max_tokens,
            "temperature": 0,
            "responseMimeType": "application/json",
        }
        if response_schema:
            generation_config["responseJsonSchema"] = response_schema
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": generation_config,
        }
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                response = self.session.post(
                    url,
                    json=payload,
                    headers={"Content-Type": "application/json", "x-goog-api-key": self.api_key},
                    timeout=self.timeout_seconds,
                )
                if response.status_code == 429 or response.status_code >= 500:
                    raise ProviderError("transient_http_error", f"Gemini returned HTTP {response.status_code}")
                try:
                    data = response.json()
                except (TypeError, ValueError) as exc:
                    raise ProviderError("malformed_response", "Gemini returned non-JSON data") from exc
                if response.status_code >= 400 or "error" in data:
                    error = data.get("error", {}) if isinstance(data, dict) else {}
                    message = error.get("message", f"Gemini returned HTTP {response.status_code}")
                    raise ProviderError("api_error", redact_sensitive_text(message, limit=320))
                return ProviderCompletion(
                    self._extract_text(data), self.provider_name, self.model,
                    (getattr(response, "headers", None) or {}).get("x-request-id"),
                    str(data["candidates"][0].get("finishReason"))
                    if data.get("candidates") and data["candidates"][0].get("finishReason") else None,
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
