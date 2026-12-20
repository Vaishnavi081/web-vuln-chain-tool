"""Short-lived credential candidates for one explicitly bounded login check.

Values discovered in a response never enter normalized findings, prompts, or
report serialization. This module keeps a usable pair only in memory between
normalization and the credential-login validator, then callers clear the vault
after attachment.
"""

from __future__ import annotations

import json
import os
from typing import Iterable

from validation.discovery import extract_credential_candidate


class CredentialVault:
    """Volatile map from redacted finding IDs to one discovered pair."""

    def __init__(self) -> None:
        self._items: dict[str, dict[str, str]] = {}

    def capture(self, katana_path: str | None, findings: list[dict]) -> None:
        if not katana_path or not os.path.isfile(katana_path):
            return

        targets: dict[str, list[dict]] = {}
        for finding in findings:
            if (finding.get("type") == "credential_exposure"
                    and (str(finding.get("source") or "").startswith("katana_credential")
                         or finding.get("source") == "katana_html_comment")):
                endpoint = str(finding.get("value") or "")
                if endpoint:
                    targets.setdefault(endpoint, []).append(finding)
                    finding["credential_candidate_available"] = False

        if not targets:
            return

        try:
            with open(katana_path, "r", encoding="utf-8", errors="replace") as source:
                for line in source:
                    try:
                        record = json.loads(line)
                    except (json.JSONDecodeError, TypeError):
                        continue
                    if not isinstance(record, dict):
                        continue
                    request = record.get("request") or {}
                    endpoint = (request.get("endpoint") or request.get("url")
                                or record.get("endpoint") or record.get("url") or "")
                    matching = targets.get(str(endpoint))
                    if not matching:
                        continue
                    response = record.get("response") or {}
                    body = response.get("body", "") if isinstance(response, dict) else ""
                    headers = response.get("headers", {}) if isinstance(response, dict) else {}
                    candidate = extract_credential_candidate(str(body), headers)
                    if not candidate or not candidate.get("username") or not candidate.get("password"):
                        continue
                    for finding in matching:
                        finding_id = str(finding.get("finding_id") or finding.get("id") or "")
                        if not finding_id:
                            continue
                        self._items[finding_id] = {
                            "credential_username": candidate["username"],
                            "credential_password": candidate["password"],
                        }
                        finding["credential_candidate_available"] = True
                    # Use at most the first pair found for each endpoint.
                    targets.pop(str(endpoint), None)
                    if not targets:
                        break
        except OSError:
            return

    def attach(self, hypotheses: Iterable[object]) -> None:
        """Attach a private runtime copy only to the fixed credential family."""
        for hypothesis in hypotheses:
            if getattr(hypothesis, "chain_type", "") != "credential_login":
                continue
            for finding in getattr(hypothesis, "findings_used", ()) or ():
                finding_id = str(finding.get("finding_id") or finding.get("id") or "")
                values = self._items.get(finding_id)
                if values:
                    hypothesis.runtime_secrets = dict(values)
                    break

    def clear(self) -> None:
        self._items.clear()
