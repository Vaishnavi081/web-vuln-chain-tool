"""Local seeded-canary oracle for explicitly instrumented lab targets.

The manifest contains hashes rather than canary values. A match attestation
contains no candidate value or candidate digest. This is a local trust boundary;
it is not a hosted attestation service or a proof that an arbitrary live target
is vulnerable.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit
from uuid import uuid4

from config.scope import ScopeContract
from config.settings import CHAIN_TYPES


_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_VARIABLE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _private_file(path: Path, label: str) -> None:
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError as exc:
        raise ValueError(f"Could not read {label}: {type(exc).__name__}") from None
    if mode & 0o077:
        raise ValueError(f"{label} must be private (chmod 600): {path.name}")


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class LabOracle:
    """Compare extracted candidate values to protected seeded-canary hashes."""

    def __init__(self, *, target_id: str, target_origin: str,
                 canary_hashes: dict[str, str], checks: dict[str, dict],
                 signing_key: bytes):
        self.target_id = target_id
        self.target_origin = next(iter(ScopeContract.for_target(target_origin).allowed_origins))
        self.canary_hashes = dict(canary_hashes)
        self.checks = {key: dict(value) for key, value in checks.items()}
        self._signing_key = bytes(signing_key)
        self.run_id = str(uuid4())

    def bind_run(self, run_id: str) -> None:
        if not isinstance(run_id, str) or not _ID_PATTERN.fullmatch(run_id):
            raise ValueError("Lab oracle run id must be a stable identifier")
        self.run_id = run_id

    @classmethod
    def load(cls, filename: str | os.PathLike) -> "LabOracle":
        manifest_path = Path(filename).expanduser().resolve()
        _private_file(manifest_path, "Lab oracle manifest")
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Could not read lab oracle manifest: {type(exc).__name__}") from None
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Lab oracle manifest must be a JSON object with version: 1")

        target_id = data.get("target_id")
        target_origin = data.get("target_origin")
        if not isinstance(target_id, str) or not _ID_PATTERN.fullmatch(target_id):
            raise ValueError("Lab oracle target_id must be a short stable identifier")
        if not isinstance(target_origin, str):
            raise ValueError("Lab oracle manifest requires target_origin")
        parsed_origin = urlsplit(target_origin)
        if parsed_origin.path not in ("", "/") or parsed_origin.query or parsed_origin.fragment:
            raise ValueError("Lab oracle target_origin must not contain a path, query, or fragment")
        # Validate scheme, hostname, credentials and port with the same parser used by scope.
        ScopeContract.for_target(target_origin)

        canary_hashes = data.get("canaries")
        if (not isinstance(canary_hashes, dict) or not canary_hashes
                or any(not isinstance(name, str) or not _ID_PATTERN.fullmatch(name)
                       or not isinstance(value, str) or not _SHA256_PATTERN.fullmatch(value)
                       for name, value in canary_hashes.items())):
            raise ValueError("canaries must map identifiers to lowercase SHA-256 hex digests")

        checks = data.get("checks")
        if not isinstance(checks, dict) or not checks:
            raise ValueError("Lab oracle manifest requires at least one chain check")
        normalized_checks = {}
        for chain_type, check in checks.items():
            if chain_type not in CHAIN_TYPES:
                raise ValueError(f"Lab oracle checks contain an unsupported chain type: {chain_type}")
            if not isinstance(check, dict) or set(check) != {"canary_id", "candidate_from"}:
                raise ValueError(f"checks.{chain_type} requires canary_id and candidate_from")
            canary_id, candidate_from = check["canary_id"], check["candidate_from"]
            if not isinstance(canary_id, str) or canary_id not in canary_hashes:
                raise ValueError(f"checks.{chain_type} references an unknown canary")
            if not isinstance(candidate_from, str) or not _VARIABLE_PATTERN.fullmatch(candidate_from):
                raise ValueError(f"checks.{chain_type}.candidate_from is not a valid variable name")
            normalized_checks[chain_type] = {"canary_id": canary_id,
                                             "candidate_from": candidate_from}

        key_file = data.get("signing_key_file")
        if not isinstance(key_file, str) or not key_file.strip():
            raise ValueError("Lab oracle manifest requires signing_key_file")
        key_path = (manifest_path.parent / key_file).resolve()
        if key_path == manifest_path:
            raise ValueError("Lab oracle manifest and signing key must be separate files")
        _private_file(key_path, "Lab oracle signing key")
        try:
            signing_key = key_path.read_bytes()
        except OSError as exc:
            raise ValueError(f"Could not read lab oracle signing key: {type(exc).__name__}") from None
        if len(signing_key) < 32:
            raise ValueError("Lab oracle signing key must contain at least 32 bytes")
        return cls(target_id=target_id, target_origin=target_origin,
                   canary_hashes=canary_hashes, checks=normalized_checks,
                   signing_key=signing_key)

    def check_target(self, target: str) -> None:
        target_origin = next(iter(ScopeContract.for_target(target).allowed_origins))
        if target_origin != self.target_origin:
            raise ValueError("Lab oracle target_origin does not match the run target")

    def check_for_hypothesis(self, chain_type: str, context: dict,
                             evidence_ref: str) -> dict | None:
        """Return a signed result for a configured chain, without echoing input."""
        check = self.checks.get(chain_type)
        if check is None:
            return None
        canary_id = check["canary_id"]
        candidate_from = check["candidate_from"]
        candidate = context.get(candidate_from) if isinstance(context, dict) else None
        if isinstance(candidate, str):
            candidate_bytes = candidate.encode("utf-8")
        elif isinstance(candidate, bytes):
            candidate_bytes = candidate
        else:
            candidate_bytes = b""
        if len(candidate_bytes) > 1024 * 1024:
            candidate_bytes = b""
        candidate_available = len(candidate_bytes) >= 8
        candidate_hash = hashlib.sha256(candidate_bytes).hexdigest()
        matched = candidate_available and hmac.compare_digest(
            candidate_hash, self.canary_hashes[canary_id]
        )
        payload = {
            "schema_version": 1,
            "attestation_id": str(uuid4()),
            "oracle": "local_seeded_canary",
            "target_id": self.target_id,
            "target_origin": self.target_origin,
            "run_id": self.run_id,
            "chain_type": chain_type,
            "canary_id": canary_id,
            "candidate_source": candidate_from,
            "evidence_ref": evidence_ref,
            "candidate_available": candidate_available,
            "matched": matched,
            "issued_at": datetime.now(timezone.utc).isoformat(),
        }
        signature = hmac.new(self._signing_key, _canonical(payload), hashlib.sha256).hexdigest()
        return {**payload, "signature": signature}

    @staticmethod
    def _redact(value, candidate: str):
        if isinstance(value, str):
            return value.replace(candidate, "[redacted lab canary]") if candidate else value
        if isinstance(value, list):
            return [LabOracle._redact(item, candidate) for item in value]
        if isinstance(value, tuple):
            return tuple(LabOracle._redact(item, candidate) for item in value)
        if isinstance(value, dict):
            return {key: LabOracle._redact(item, candidate) for key, item in value.items()}
        return value

    def adjudicate_hypothesis(self, hypothesis, context: dict,
                              redact_targets: tuple | list = ()) -> bool:
        """Attach an attestation and redact the candidate from reportable state."""
        chain_type = str(getattr(hypothesis, "chain_type", "unknown"))
        check = self.checks.get(chain_type)
        hypothesis.oracle_evidence = []
        if check is None:
            hypothesis.validated = False
            hypothesis.status = "observed"
            hypothesis.validation_reason = (
                "Lab oracle is enabled, but this chain has no configured seeded-canary check"
            )
            return False

        candidate_from = check["candidate_from"]
        candidate = context.get(candidate_from) if isinstance(context, dict) else None
        attestation = self.check_for_hypothesis(
            chain_type, context, evidence_ref=f"{chain_type}:{candidate_from}"
        )
        if isinstance(candidate, str) and candidate:
            for event in hypothesis.evidence:
                if isinstance(event, dict):
                    redacted_event = self._redact(event, candidate)
                    event.clear()
                    event.update(redacted_event)
            hypothesis.findings_used = self._redact(hypothesis.findings_used, candidate)
            redacted_context = self._redact(context, candidate)
            context.clear()
            context.update(redacted_context)
            context.pop(candidate_from, None)
            for target in redact_targets:
                if isinstance(target, list):
                    target[:] = [self._redact(item, candidate) for item in target]
        elif isinstance(candidate, bytes) and candidate:
            # Extracted HTTP variables are text; bytes are supported by the
            # comparison API but are never serialized into hypothesis reports.
            context.pop(candidate_from, None)
        hypothesis.extracted_context = context
        signature_valid = bool(attestation and self.verify_attestation(
            attestation, self._signing_key
        ))
        matched = bool(signature_valid and attestation and attestation.get("matched"))
        hypothesis.oracle_evidence = [{
            "matched": matched,
            "candidate_available": bool(attestation and attestation.get("candidate_available")),
            "signature_valid": signature_valid,
            "canary_id": check["canary_id"],
            "candidate_source": candidate_from,
            "attestation": attestation,
        }]
        hypothesis.validated = matched
        if matched:
            hypothesis.status = "confirmed"
            hypothesis.validation_reason = "Local lab oracle matched the configured seeded canary"
        else:
            hypothesis.status = "observed"
            hypothesis.validation_reason = "Configured lab oracle did not match a seeded canary"
        return matched

    @staticmethod
    def verify_attestation(attestation: dict, signing_key: bytes) -> bool:
        if not isinstance(attestation, dict) or not isinstance(signing_key, bytes):
            return False
        signature = attestation.get("signature")
        payload = {key: value for key, value in attestation.items() if key != "signature"}
        if not isinstance(signature, str) or not _SHA256_PATTERN.fullmatch(signature):
            return False
        expected = hmac.new(signing_key, _canonical(payload), hashlib.sha256).hexdigest()
        return hmac.compare_digest(signature, expected)
