"""Common interface for Phase 10 model providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderCompletion:
    """A provider response with only reproducibility metadata."""

    text: str
    provider: str
    model: str
    response_id: str | None = None
    finish_reason: str | None = None


class ProviderError(RuntimeError):
    """A model-provider failure that can be recorded without failover."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class LLMProvider(ABC):
    """Provider-neutral structured completion interface."""

    provider_name: str

    @abstractmethod
    def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int,
        response_schema: dict | None = None,
    ) -> ProviderCompletion:
        raise NotImplementedError
