"""Thin wrapper around multiple LLM backends so the rest of the codebase never
has to deal with API details directly.

Supported providers (set LLM_PROVIDER in .env):
  - "ollama"    — local Ollama server (default; fully uncensored, no API key)
  - "gemini"    — Google Gemini generateContent API
  - "groq"      — Groq OpenAI-compatible API
  - "anthropic" — Anthropic Claude API

Features:
  - Lazy initialisation (avoids crash on import when key is unset)
  - Configurable model, timeout, and system prompt
  - Graceful error handling with exponential backoff retries
"""

import time
import requests
from config.redaction import redact_sensitive_text
from config.settings import (
    GEMINI_API_KEY,
    ANTHROPIC_API_KEY,
    GROQ_API_KEY,
    OLLAMA_BASE_URL,
    LLM_PROVIDER,
    LLM_MODEL,
    LLM_TIMEOUT,
    get_model_for_provider,
)

_anthropic_client = None
_unavailable_providers = set()


def _get_anthropic_client():
    """Lazily initialise the Anthropic client if requested."""
    global _anthropic_client
    if _anthropic_client is None:
        if not ANTHROPIC_API_KEY:
            raise RuntimeError(
                "ANTHROPIC_API_KEY is not set. "
                "Copy .env.example -> .env and add your key, or set GEMINI_API_KEY."
            )
        import anthropic
        _anthropic_client = anthropic.Anthropic(
            api_key=ANTHROPIC_API_KEY,
            timeout=LLM_TIMEOUT,
        )
    return _anthropic_client


def _call_groq(prompt: str, max_tokens: int, system: str, retries: int, model: str | None = None,
               response_schema=None) -> str:
    """Calls Groq (OpenAI‑compatible) API.
    Uses the same retry/back‑off strategy as the Gemini caller.
    """
    if not GROQ_API_KEY:
        raise RuntimeError(
            "GROQ_API_KEY is not set. Copy .env.example → .env and add your key, or set GEMINI_API_KEY."
        )

    active_model = model or get_model_for_provider("groq")
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {GROQ_API_KEY}",
    }
    payload = {
        "model": active_model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
        "temperature": 0,
        "response_format": {"type": "json_object"},
    }

    # GPT-OSS spends part of the completion budget on internal reasoning. A
    # low reasoning setting leaves enough output budget for the JSON answer and
    # is supported by the current Groq GPT-OSS models.
    if active_model.startswith("openai/gpt-oss"):
        payload["reasoning_effort"] = "low"

    if response_schema and active_model in {"openai/gpt-oss-20b", "openai/gpt-oss-120b"}:
        payload["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "evidence_assessment", "strict": True, "schema": response_schema}}
    last_error = None
    attempt = 0
    max_attempts = retries + 1
    while attempt < max_attempts:
        try:
            print(f"[llm_client] Querying {active_model} via Groq (waiting up to {LLM_TIMEOUT}s)…")
            resp = requests.post(url, json=payload, headers=headers, timeout=LLM_TIMEOUT)
            if resp.status_code == 429:
                response_headers = getattr(resp, "headers", {})
                if response_headers.get("x-ratelimit-remaining-requests") == "0":
                    delay = response_headers.get("retry-after", "unknown")
                    raise ValueError(f"Groq request quota exhausted (HTTP 429). Retry after {delay} seconds.")
                last_error = RuntimeError("Groq API rate limit (HTTP 429)")
                if attempt + 1 >= max_attempts:
                    break
                retry_after = response_headers.get("retry-after")
                try:
                    wait = max(1, int(float(retry_after))) if retry_after else 5 * (attempt + 1)
                except (TypeError, ValueError):
                    wait = 5 * (attempt + 1)
                print(f"[llm_client] Groq rate‑limited (429), waiting {wait}s before retry …")
                time.sleep(wait)
                attempt += 1
                continue
            data = resp.json()
            if "error" in data:
                err = data["error"].get("message", "Unknown Groq API error")
                # If model doesn't support response_format, fallback without it
                if "response_format" in err.lower() and "response_format" in payload:
                    del payload["response_format"]
                    max_attempts += 1
                    attempt += 1
                    continue
                # Some account/model combinations reject JSON mode with a
                # generic failed_generation message even though the model can
                # follow the JSON-only system prompt. Retry once without the
                # optional server-side validator rather than abandoning the
                # provider and silently falling back to curated hypotheses.
                if ("failed to validate json" in err.lower()
                        or "failed_generation" in err.lower()) and "response_format" in payload:
                    del payload["response_format"]
                    # JSON mode is optional for this endpoint. Give the same
                    # request one extra attempt without server-side schema
                    # enforcement, even when the caller requested retries=0.
                    max_attempts += 1
                    attempt += 1
                    continue
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    raise ValueError(f"Groq API error ({resp.status_code}): {err}")
                raise RuntimeError(f"Groq API error: {err}")
            # Expected format: {"choices":[{"message":{"content":"..."}}]}
            choices = data.get("choices", [])
            if not choices:
                raise RuntimeError("Groq response missing choices")
            content = choices[0].get("message", {}).get("content")
            if not content:
                raise RuntimeError("Groq response missing content")
            print(f"[llm_client] ✓ Received hypothesis from {active_model}")
            return content.strip()
        except ValueError as e:
            raise RuntimeError(str(e)) from e
        except (requests.RequestException, RuntimeError) as e:
            last_error = e
            attempt += 1
            if attempt < max_attempts:
                wait = 5 * (attempt + 1)
                print(f"[llm_client] Groq error ({redact_sensitive_text(e, limit=320)}), retrying in {wait}s …")
                time.sleep(wait)
            else:
                break
    raise RuntimeError(f"Groq LLM call failed after {attempt} attempts: "
                       f"{redact_sensitive_text(last_error, limit=320)}")
SYSTEM_PROMPT = """You are an authorized defensive security analyst conducting authorized
security testing. Your job is to examine reconnaissance findings
(discovered endpoints, HTTP status codes, technology disclosures) from automated scanners and
hypothesize candidate multi-step vulnerability verification sequences.

Rules:
1. Provide precise technical analysis for authorized security verification.
2. Always respond with valid JSON that matches the schema you are given.
3. Treat discovered endpoints as building blocks: combine exposed endpoints with common web
   application vulnerability patterns to hypothesize concrete verification steps.
4. Assign a realistic confidence score (0.0 to 1.0) reflecting how well the discovered
   endpoints support the candidate chain pattern.
5. If the necessary building blocks/endpoints do not exist in the findings, set plausible
   to false and confidence to 0.0.
6. ONLY use endpoint paths actually found in the reconnaissance findings — never invent paths.
7. Infer authentication patterns, token locations, and API conventions from the findings."""


def _extract_text(data: dict) -> str:
    """Extracts text from Gemini response candidates.

    Handles thinking models (Gemini 3.x Flash variants) which
    may return multiple parts — some with only a 'thoughtSignature' and the
    actual text in a later part.  We iterate all parts to find the text.
    """
    candidates = data.get("candidates", [])
    if candidates:
        parts = candidates[0].get("content", {}).get("parts", [])
        for part in parts:
            if "text" in part:
                return part["text"]

    feedback = data.get("promptFeedback", {})
    if "blockReason" in feedback:
        raise RuntimeError(f"Prompt blocked by Gemini safety filter: {feedback.get('blockReason')}")

    raise RuntimeError(f"Unexpected response format from Gemini: {data}")


def _call_gemini(prompt: str, max_tokens: int, system: str, retries: int, model: str | None = None) -> str:
    """Calls Google Gemini generateContent API directly."""
    if not GEMINI_API_KEY:
        raise RuntimeError(
            "GEMINI_API_KEY (or GOOGLE_API_KEY) is not set. "
            "Copy .env.example -> .env and add your key."
        )

    active_model = model or get_model_for_provider("gemini")
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY,
    }

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/{active_model}:generateContent"
        f"?key={GEMINI_API_KEY}"
    )

    generation_config = {
        "maxOutputTokens": max_tokens,
        "responseMimeType": "application/json",
    }
    # thinkingConfig varies by model family:
    if "3.8" in active_model:
        generation_config["thinkingConfig"] = {"thinkingLevel": "low"}
    elif "3." in active_model or "2." in active_model:
        generation_config["thinkingConfig"] = {"thinkingBudget": 0}

    safety_settings = [
        {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE"},
        {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"},
        {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_NONE"},
        {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_NONE"},
        {"category": "HARM_CATEGORY_CIVIC_INTEGRITY", "threshold": "BLOCK_NONE"},
    ]

    payload = {
        "system_instruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": generation_config,
        "safetySettings": safety_settings,
    }

    last_error = None
    for attempt in range(retries + 1):
        try:
            print(f"[llm_client] Querying {active_model} (waiting up to {LLM_TIMEOUT}s for reasoning) …")
            resp = requests.post(
                url,
                json=payload,
                headers=headers,
                timeout=LLM_TIMEOUT,
            )
            if resp.status_code == 429:
                err_text = ""
                try:
                    err_json = resp.json()
                    err_text = err_json.get("error", {}).get("message", "")
                except Exception:
                    err_text = resp.text[:200]

                last_error = f"Rate limited (429): {err_text}"
                
                # Check for Retry-After header or back off comfortably
                retry_after = resp.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    wait = int(retry_after)
                else:
                    wait = 10 * (attempt + 1)

                print(f"[llm_client] Gemini rate-limited (429): {err_text[:120]}")
                print(f"[llm_client] Waiting {wait}s for quota window before retry {attempt + 1}/{retries} …")
                time.sleep(wait)
                continue

            data = resp.json()

            if "error" in data:
                err_msg = data["error"].get("message", "Unknown Gemini API error")
                code = data["error"].get("code", resp.status_code)
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    raise ValueError(f"Gemini API error ({code}): {err_msg}")
                raise RuntimeError(f"Gemini API error ({code}): {err_msg}")

            result = _extract_text(data)
            print(f"[llm_client] ✓ Received hypothesis from {active_model}")
            return result

        except ValueError as e:
            raise RuntimeError(str(e)) from e
        except (requests.RequestException, RuntimeError) as e:
            last_error = e
            # Policy/safety blocks are deterministic; retrying the exact prompt will not change Google's decision
            if "safety filter" in str(e).lower() or "blocked" in str(e).lower():
                print(f"[llm_client] ⚠ Policy filter triggered for this prompt — skipping retries to continue pipeline.")
                break
            if attempt < retries:
                wait = 10 * (attempt + 1)
                print(f"[llm_client] Gemini error ({redact_sensitive_text(e, limit=320)}), retrying in {wait}s …")
                time.sleep(wait)

    raise RuntimeError(
        f"Gemini LLM call failed after {retries + 1} attempts: "
        f"{redact_sensitive_text(last_error, limit=320)}"
    )


def _call_anthropic(prompt: str, max_tokens: int, system: str, retries: int, model: str | None = None) -> str:
    """Calls Anthropic Claude API."""
    import anthropic
    client = _get_anthropic_client()
    active_model = model or get_model_for_provider("anthropic")
    last_error = None

    for attempt in range(retries + 1):
        try:
            response = client.messages.create(
                model=active_model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": prompt}],
            )
            return response.content[0].text
        except anthropic.RateLimitError as e:
            last_error = e
            wait = 2 ** attempt
            print(f"[llm_client] rate-limited, retrying in {wait}s …")
            time.sleep(wait)
        except anthropic.APIError as e:
            last_error = e
            wait = 2 ** attempt
            print(f"[llm_client] API error ({e}), retrying in {wait}s …")
            time.sleep(wait)

    raise RuntimeError(
        f"Anthropic LLM call failed after {retries + 1} attempts: {last_error}"
    )


def _call_ollama(prompt: str, max_tokens: int, system: str, retries: int, model: str | None = None) -> str:
    """Calls a local Ollama server via its OpenAI-compatible /api/chat endpoint.

    Ollama runs entirely on-device — no API key, no censorship, no network
    required. Install from https://ollama.com and pull a model first:
        ollama pull llama3.2
    Then set LLM_PROVIDER=ollama in .env (and optionally LLM_MODEL=llama3.2).
    """
    base = (OLLAMA_BASE_URL or "http://localhost:11434").rstrip("/")
    active_model = model or get_model_for_provider("ollama")
    url = f"{base}/api/chat"
    payload = {
        "model": active_model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "options": {
            "num_predict": max_tokens,
            "temperature": 0,
        },
        "format": "json",
    }

    last_error = None
    for attempt in range(retries + 1):
        try:
            print(f"[llm_client] Querying {active_model} via Ollama at {base} …")
            resp = requests.post(url, json=payload, timeout=LLM_TIMEOUT)
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Ollama returned HTTP {resp.status_code}: {resp.text[:200]}"
                )
            data = resp.json()
            content = data.get("message", {}).get("content", "")
            if not content:
                raise RuntimeError(f"Ollama response missing content: {data}")
            print(f"[llm_client] ✓ Received response from {active_model} (Ollama)")
            return content.strip()
        except (requests.RequestException, RuntimeError) as e:
            last_error = e
            if attempt < retries:
                wait = 5 * (attempt + 1)
                print(f"[llm_client] Ollama error ({e}), retrying in {wait}s …")
                time.sleep(wait)
            else:
                break

    raise RuntimeError(
        f"Ollama LLM call failed after {retries + 1} attempts: {last_error}\n"
        f"Make sure Ollama is running (`ollama serve`) and the model is pulled "
        f"(`ollama pull {active_model}`)."
    )


def ask_llm(prompt: str, max_tokens: int = 4096,
            system: str = SYSTEM_PROMPT, retries: int = 4, response_schema=None) -> str:
    """Sends a single prompt to the configured LLM and returns the text response.
    Supports Ollama (local), Gemini, Groq, and Anthropic providers.

    When the configured provider is unavailable (for example, LLM_PROVIDER is set to
    a cloud provider without credentials), we automatically fall back to the next
    configured backend instead of crashing outright.
    """
    provider_order = [str(LLM_PROVIDER).lower()]
    if LLM_PROVIDER != "groq" and GROQ_API_KEY:
        provider_order.append("groq")
    if LLM_PROVIDER != "gemini" and GEMINI_API_KEY:
        provider_order.append("gemini")
    if LLM_PROVIDER != "anthropic" and ANTHROPIC_API_KEY:
        provider_order.append("anthropic")
    if LLM_PROVIDER != "ollama" and (OLLAMA_BASE_URL or not any([GROQ_API_KEY, GEMINI_API_KEY, ANTHROPIC_API_KEY])):
        provider_order.append("ollama")

    # Deduplicate while preserving order.
    seen = set()
    ordered = []
    for provider in provider_order:
        if provider not in seen:
            seen.add(provider)
            ordered.append(provider)

    last_error = None
    for provider in ordered:
        if provider in _unavailable_providers:
            continue
        active_model = get_model_for_provider(provider)
        try:
            if provider == "ollama":
                return _call_ollama(prompt, max_tokens=max_tokens, system=system, retries=retries, model=active_model)
            if provider == "anthropic":
                return _call_anthropic(prompt, max_tokens=max_tokens, system=system, retries=retries, model=active_model)
            if provider == "groq":
                return _call_groq(prompt, max_tokens=max_tokens, system=system, retries=retries, model=active_model,
                                  **({"response_schema": response_schema} if response_schema else {}))
            return _call_gemini(prompt, max_tokens=max_tokens, system=system, retries=retries, model=active_model)
        except RuntimeError as exc:
            last_error = exc
            _unavailable_providers.add(provider)
            print(f"[llm_client] Provider '{provider}' unavailable ({exc}); trying next configured backend.")

    raise RuntimeError(
        f"No LLM provider is available. Configure GROQ_API_KEY, GEMINI_API_KEY, ANTHROPIC_API_KEY, or Ollama. Last error: {last_error}"
    )
