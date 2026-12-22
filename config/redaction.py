"""Redact secret-bearing values from diagnostics before they are logged or saved."""

from __future__ import annotations

import re


_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def redact_sensitive_text(value: object, *, limit: int | None = None) -> str:
    text = str(value)
    # Remove complete URLs because any query parameter may contain a credential.
    text = _URL.sub("<url>", text)
    text = re.sub(
        r"(?i)([?&](?:key|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password)=)[^&\s\"'<>)]*",
        r"\1<redacted>", text,
    )
    text = re.sub(r"\bAIza[A-Za-z0-9_-]{20,}\b", "<redacted-key>", text)
    text = re.sub(r"(?i)Bearer\s+[^\s,;)]+", "Bearer <redacted>", text)
    text = re.sub(
        r"(?i)\b(password|passwd|token|authorization|cookie|secret|api[_-]?key)\b"
        r"([\s\"']*[:=][\s\"']*)[^\s,;}\"']+",
        r"\1\2<redacted>", text,
    )
    text = re.sub(r"\b[A-Za-z0-9_-]{48,}\b", "<redacted-value>", text)
    text = " ".join(text.split())
    return text[:limit] if limit is not None else text
