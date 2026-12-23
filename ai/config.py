"""Configuration for the opt-in Phase 10 semantic discovery component."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from typing import Mapping

from dotenv import load_dotenv


SUPPORTED_PROVIDERS = frozenset({"gemini", "groq"})
DEFAULT_MODELS = {
    "gemini": "gemini-3.1-flash-lite",
    "groq": "openai/gpt-oss-20b",
}
PROMPT_VERSION = "semantic-discovery-v1.3"
SCHEMA_VERSION = 1


def _env_bool(environ: Mapping[str, str], *names: str, default: bool = False) -> bool:
    for name in names:
        if name in environ:
            value = environ[name].strip().casefold()
            if value in {"1", "true", "yes", "on"}:
                return True
            if value in {"0", "false", "no", "off"}:
                return False
            raise ValueError(f"{name} must be a boolean")
    return default


def _env_int(environ: Mapping[str, str], name: str, default: int, *, minimum: int = 1) -> int:
    value = environ.get(name, str(default)).strip()
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if parsed < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    return parsed


@dataclass(frozen=True)
class AIConfig:
    """Explicit provider configuration.

    ``api_key`` is intentionally excluded from ``repr`` and public metadata.
    The component never switches providers after a request failure; a failed
    provider call is recorded by :class:`ai.reasoning.SemanticDiscoveryResult`.
    """

    enabled: bool = False
    provider: str = "gemini"
    model: str = DEFAULT_MODELS["gemini"]
    api_key: str | None = field(default=None, repr=False)
    timeout_seconds: int = 90
    max_tokens: int = 1600
    retries: int = 0
    max_proposals: int = 12
    prompt_version: str = PROMPT_VERSION
    schema_version: int = SCHEMA_VERSION

    def validate(self) -> "AIConfig":
        provider = self.provider.strip().casefold()
        if provider not in SUPPORTED_PROVIDERS:
            raise ValueError(
                f"AI semantic discovery supports only {sorted(SUPPORTED_PROVIDERS)}; "
                f"got {self.provider!r}"
            )
        if not self.model or len(self.model) > 160 or any(ch.isspace() for ch in self.model):
            raise ValueError("AI model must be a non-empty token without whitespace")
        if self.timeout_seconds < 1 or self.max_tokens < 1 or self.retries < 0:
            raise ValueError("AI timeout, token limit and retries have invalid values")
        if self.max_proposals < 1 or self.max_proposals > 100:
            raise ValueError("AI max_proposals must be between 1 and 100")
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError("unsupported AI schema version")
        return self

    def public_metadata(self) -> dict[str, object]:
        """Return reproducibility metadata without credentials."""
        return {
            "provider": self.provider,
            "model": self.model,
            "enabled": self.enabled,
            "prompt_version": self.prompt_version,
            "schema_version": self.schema_version,
            "timeout_seconds": self.timeout_seconds,
            "max_tokens": self.max_tokens,
            "retries": self.retries,
            "max_proposals": self.max_proposals,
        }


def config_from_env(environ: Mapping[str, str] | None = None, *,
                    provider_override: str | None = None) -> AIConfig:
    """Build Phase 10 configuration from environment variables.

    The component is disabled by default so importing or running the existing
    deterministic discovery engine cannot cause a model request.
    """
    if environ is None:
        load_dotenv()
        environ = os.environ

    provider = (provider_override or environ.get("LLM_PROVIDER", "gemini")).strip().casefold() or "gemini"
    model = (environ.get(f"{provider.upper()}_MODEL")
             or (environ.get("LLM_MODEL") if provider == environ.get("LLM_PROVIDER", "gemini").strip().casefold() else None)
             or DEFAULT_MODELS.get(provider, ""))
    if provider == "gemini":
        api_key = environ.get("GEMINI_API_KEY") or environ.get("GOOGLE_API_KEY")
    elif provider == "groq":
        api_key = environ.get("GROQ_API_KEY")
    else:
        api_key = None
    return AIConfig(
        enabled=_env_bool(environ, "AI_SEMANTIC_DISCOVERY_ENABLED",
                          "SEMANTIC_DISCOVERY_ENABLED", default=False),
        provider=provider,
        model=model,
        api_key=api_key,
        timeout_seconds=_env_int(environ, "AI_TIMEOUT", int(environ.get("LLM_TIMEOUT", "90"))),
        max_tokens=_env_int(environ, "AI_MAX_TOKENS", int(environ.get("LLM_MAX_TOKENS", "1600"))),
        retries=_env_int(environ, "AI_RETRIES", int(environ.get("LLM_RETRIES", "0")), minimum=0),
        max_proposals=_env_int(environ, "AI_MAX_PROPOSALS", 12),
    )
