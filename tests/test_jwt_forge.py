"""Tests for the JWT forging helper and the validator's forge_jwt step.
All offline — no target or network. RS256 tests skip if cryptography is absent.

Run with: pytest tests/ from the project root.
"""

import pytest

jwt = pytest.importorskip("jwt")  # PyJWT required for this module

from validation.jwt_forge import (
    forge_none, forge_hs256, forge, forge_from_token,
    candidate_tokens, decode_unverified, _deep_merge,
)
from validation.validator import _run_forge_step


# ── forge_none ──────────────────────────────────────────────────────

def test_forge_none_structure_and_claims():
    token = forge_none({"data": {"email": "admin@juice-sh.op"}})
    assert token.endswith(".")  # empty signature segment
    header, payload = decode_unverified(token)
    assert header["alg"] == "none"
    assert payload["data"]["email"] == "admin@juice-sh.op"


# ── forge_hs256 ─────────────────────────────────────────────────────

def test_forge_hs256_roundtrips_with_same_secret():
    secret = "PRETEND_PUBLIC_KEY_PEM_AT_LEAST_32_BYTES_LONG!"
    token = forge_hs256({"role": "admin"}, secret)
    decoded = jwt.decode(token, secret, algorithms=["HS256"])
    assert decoded["role"] == "admin"


# ── forge dispatcher ────────────────────────────────────────────────

def test_forge_requires_secret_for_hs256():
    with pytest.raises(ValueError):
        forge({"a": 1}, "hs256_secret")


def test_forge_unknown_strategy():
    with pytest.raises(ValueError):
        forge({"a": 1}, "bogus")


# ── forge_from_token (deep merge preserves siblings) ────────────────

def test_forge_from_token_preserves_other_fields():
    original = forge_none({"data": {"email": "user@x.op", "id": 42}, "iat": 1})
    forged = forge_from_token(
        original, {"data": {"email": "admin@juice-sh.op"}}, "none")
    _, payload = decode_unverified(forged)
    assert payload["data"]["email"] == "admin@juice-sh.op"
    assert payload["data"]["id"] == 42        # sibling kept
    assert payload["iat"] == 1                # top-level sibling kept


def test_deep_merge_nested():
    out = _deep_merge({"a": {"b": 1, "c": 2}}, {"a": {"b": 9}})
    assert out == {"a": {"b": 9, "c": 2}}


# ── candidate_tokens ────────────────────────────────────────────────

def test_candidate_tokens_always_has_none_only_without_keys():
    cands = candidate_tokens({"role": "admin"})
    assert set(cands) == {"none"}


def test_candidate_tokens_adds_hs256_when_public_key_given():
    cands = candidate_tokens({"role": "admin"}, public_key="PUBLIC_KEY_PEM_AT_LEAST_32_BYTES_FOR_HS256")
    assert set(cands) == {"none", "hs256_secret"}


# ── RS256 (needs cryptography) ──────────────────────────────────────

def test_rs256_roundtrip():
    crypto = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    token = forge({"role": "admin"}, "rs256_key", private_key=priv_pem)
    decoded = jwt.decode(token, pub_pem, algorithms=["RS256"])
    assert decoded["role"] == "admin"


# ── validator forge_jwt step wiring ─────────────────────────────────

def test_forge_step_binds_token_into_context():
    context = {"token": forge_none({"data": {"email": "user@x.op"}})}
    step = {
        "action": "forge_jwt",
        "strategy": "none",
        "source": "{{token}}",
        "overrides": {"data": {"email": "admin@juice-sh.op"}},
        "bind": "forged_token",
    }
    ok = _run_forge_step(1, step, context)
    assert ok is True
    assert "forged_token" in context
    _, payload = decode_unverified(context["forged_token"])
    assert payload["data"]["email"] == "admin@juice-sh.op"


def test_forge_step_missing_secret_fails_cleanly():
    context = {}
    step = {"action": "forge_jwt", "strategy": "hs256_secret",
            "claims": {"role": "admin"}, "bind": "t"}
    assert _run_forge_step(1, step, context) is False
    assert "t" not in context


def test_forge_step_without_source_requires_explicit_claims():
    context = {}
    step = {"action": "forge_jwt", "strategy": "none", "bind": "t"}
    assert _run_forge_step(1, step, context) is False
    assert "t" not in context
