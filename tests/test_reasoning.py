"""Tests for the reasoning loop logic: confidence parsing, sanitization,
email generation, and decision flow.
"""

from reasoning.react_loop import (
    _parse_confidence,
    _sanitize_steps,
    _ensure_login_steps_have_email,
    _unique_email,
)
from reasoning.hypothesis import Hypothesis


def test_parse_confidence_float():
    assert _parse_confidence({"confidence": 0.85}) == 0.85
    assert _parse_confidence({"confidence": "0.42"}) == 0.42


def test_parse_confidence_percentage():
    assert _parse_confidence({"confidence": 85}) == 0.85
    assert _parse_confidence({"confidence": 100}) == 1.0


def test_parse_confidence_clamped():
    assert _parse_confidence({"confidence": 1.5}) == 1.0
    assert _parse_confidence({"confidence": -0.2}) == 0.0


def test_parse_confidence_rejects_non_finite_values():
    assert _parse_confidence({"confidence": float("nan")}) == 0.2
    assert _parse_confidence({"confidence": float("inf")}) == 0.2
    assert _parse_confidence({"confidence": "NaN"}) == 0.2
    assert _parse_confidence({"confidence": "inf"}) == 0.2


def test_parse_confidence_heuristic_fallback():
    assert _parse_confidence({"plausible": True}) == 0.7
    assert _parse_confidence({"plausible": False}) == 0.2
    assert _parse_confidence({}) == 0.2


def test_unique_email():
    e1 = _unique_email("juice-sh.op")
    e2 = _unique_email("juice-sh.op")
    assert "@juice-sh.op" in e1
    assert e1.startswith("mass_admin_")
    # Should be unique or at least formatted properly
    assert len(e1) > 20


def test_sanitize_steps_path_corrections():
    steps = [
        {"method": "POST", "path": "/user/login", "body": {}},
        {"method": "POST", "path": "/register", "body": {"password": "abc"}},
    ]
    cleaned = _sanitize_steps(steps, profile="juice-shop")
    assert cleaned[0]["path"] == "/rest/user/login"
    assert cleaned[1]["path"] == "/api/Users"
    assert cleaned[1]["body"]["repeatPassword"] == "abc"
    assert cleaned[1]["body"]["role"] == "admin"
    assert "mass_admin_" in cleaned[1]["body"]["email"]


def test_sanitize_steps_login_token_path():
    steps = [
        {
            "method": "POST",
            "path": "/rest/user/login",
            "expect": {"json_has": "token"},
            "extract": {"token": "token"},
        }
    ]
    cleaned = _sanitize_steps(steps, profile="juice-shop")
    assert cleaned[0]["expect"]["json_has"] == "authentication.token"
    assert cleaned[0]["extract"]["token"] == "authentication.token"


def test_ensure_login_steps_have_email():
    steps = [
        {"method": "POST", "path": "/rest/user/login", "body": {}}
    ]
    cleaned = _ensure_login_steps_have_email(steps, profile="juice-shop")
    assert cleaned[0]["body"]["email"] == "' OR '1'='1"
    assert cleaned[0]["body"]["password"] == "x"


def test_sanitize_steps_syncs_registered_credentials_to_login():
    steps = [
        {"method": "POST", "path": "/api/Users", "body": {"password": "SecretPassword!"}},
        {"method": "POST", "path": "/rest/user/login", "body": {}},
        {"method": "GET", "path": "/api/Users"},
    ]
    cleaned = _sanitize_steps(steps, profile="juice-shop")
    registered_email = cleaned[0]["body"]["email"]
    assert cleaned[1]["body"]["email"] == registered_email
    assert cleaned[1]["body"]["password"] == "SecretPassword!"


def test_extract_json_with_codeblock_and_trailing_commas():
    from reasoning.react_loop import _extract_json
    raw = """Here is the response:
```json
{
  "plausible": true,
  "confidence": 0.85,
  "reasoning": "Using the none algorithm to forge a token.",
  "steps": [
    // Step 1: login
    {"method": "POST", "path": "/rest/user/login", },
    // Step 2: forge
    {"action": "forge_jwt", "strategy": "none", "overrides": {"data": {"email": "admin@juice-sh.op"}}, },
  ],
}
```
Please let me know if you need changes."""
    parsed = _extract_json(raw)
    assert parsed is not None
    assert parsed["plausible"] is True
    assert parsed["confidence"] == 0.85
    assert len(parsed["steps"]) == 2
    assert parsed["steps"][1]["action"] == "forge_jwt"


def test_extract_json_with_unescaped_internal_quotes_and_newlines():
    from reasoning.react_loop import _extract_json
    raw = """{
  "plausible": true,
  "confidence": 0.9,
  "reasoning": "The scan revealed the hidden endpoint /api/Users, which is the Juice Shop's endpoint for "users". An attacker can inject "role": "admin" into the body.
Here is line 2 of reasoning.",
  "steps": [
    {"method": "POST", "path": "/api/Users", "body": {"role": "admin"}}
  ]
}"""
    parsed = _extract_json(raw)
    assert parsed is not None
    assert parsed["plausible"] is True
    assert parsed["confidence"] == 0.9
    assert len(parsed["steps"]) == 1


def test_extract_json_truncated():
    from reasoning.react_loop import _extract_json
    raw = """{"plausible": true, "confidence": 0.85, "reasoning": "Testing truncation", "steps": [{"method": "POST", "path": "/login" """
    parsed = _extract_json(raw)
    assert parsed is not None
    assert parsed["plausible"] is True
    assert len(parsed["steps"]) == 1


def test_expanded_chain_definitions_in_fallbacks():
    from config.settings import CHAIN_TYPES
    from reasoning.react_loop import _get_fallback_hypotheses

    sample_findings = [
        {"type": "endpoint", "value": "/login", "source": "ffuf", "severity": "info", "detail": "status=200"},
        {"type": "hidden_endpoint", "value": "/api/users", "source": "ffuf", "severity": "info", "detail": "status=401"},
        {"type": "endpoint", "value": "/file?name=", "source": "ffuf", "severity": "info", "detail": "status=200"},
        {"type": "endpoint", "value": "/fetch?url=", "source": "ffuf", "severity": "info", "detail": "status=200"},
    ]
    fallbacks = _get_fallback_hypotheses(sample_findings)
    assert len(fallbacks) == len(CHAIN_TYPES)
    for ctype in CHAIN_TYPES:
        assert ctype in fallbacks
        hypo = fallbacks[ctype]
        assert hypo.chain_type == ctype
        assert len(hypo.steps) > 0
        assert hypo.confidence > 0.0


# ── Action masking / target_chains filtering tests ───────────────────

def test_action_masking_entry_chains_only():
    """When target_chains=ENTRY_CHAINS, post-auth chains should be excluded."""
    from config.settings import ENTRY_CHAINS, POST_AUTH_CHAINS
    from reasoning.react_loop import _get_fallback_hypotheses

    sample_findings = [
        {"type": "endpoint", "value": "/login", "source": "ffuf",
         "severity": "info", "detail": "status=200"},
        {"type": "hidden_endpoint", "value": "/api/users", "source": "ffuf",
         "severity": "info", "detail": "status=401"},
    ]
    fallbacks = _get_fallback_hypotheses(sample_findings)

    # Simulate what generate_hypotheses does with target_chains filtering:
    # Only iterate over ENTRY_CHAINS, skipping POST_AUTH_CHAINS
    filtered = {k: v for k, v in fallbacks.items() if k in ENTRY_CHAINS}
    excluded = {k: v for k, v in fallbacks.items() if k in POST_AUTH_CHAINS}

    # Entry chains should be present
    assert len(filtered) == len(ENTRY_CHAINS)
    for ctype in ENTRY_CHAINS:
        assert ctype in filtered

    # Post-auth chains should be excluded from the filtered set
    for ctype in POST_AUTH_CHAINS:
        assert ctype not in filtered
        assert ctype in excluded  # but they still exist in the full fallback set


def test_action_masking_post_auth_chains_only():
    """When target_chains=POST_AUTH_CHAINS, only post-auth chains are generated."""
    from config.settings import ENTRY_CHAINS, POST_AUTH_CHAINS
    from reasoning.react_loop import _get_fallback_hypotheses

    sample_findings = [
        {"type": "endpoint", "value": "/login", "source": "ffuf",
         "severity": "info", "detail": "status=200"},
        {"type": "hidden_endpoint", "value": "/api/users", "source": "ffuf",
         "severity": "info", "detail": "status=401"},
    ]
    fallbacks = _get_fallback_hypotheses(sample_findings)

    # Only iterate over POST_AUTH_CHAINS (Pass 2 scenario)
    filtered = {k: v for k, v in fallbacks.items() if k in POST_AUTH_CHAINS}

    assert len(filtered) == len(POST_AUTH_CHAINS)
    for ctype in POST_AUTH_CHAINS:
        assert ctype in filtered
    for ctype in ENTRY_CHAINS:
        assert ctype not in filtered


def test_entry_and_post_auth_chains_are_complete():
    """ENTRY_CHAINS + POST_AUTH_CHAINS should equal CHAIN_TYPES exactly."""
    from config.settings import CHAIN_TYPES, ENTRY_CHAINS, POST_AUTH_CHAINS

    assert set(ENTRY_CHAINS + POST_AUTH_CHAINS) == set(CHAIN_TYPES)
    # No overlap between the two sets
    assert not set(ENTRY_CHAINS) & set(POST_AUTH_CHAINS)


def test_main_parse_cookie_string():
    """parse_cookie_string should handle semicolon-delimited cookies."""
    from main import parse_cookie_string

    cookies = parse_cookie_string("PHPSESSID=abc123; security=low; token=xyz")
    assert cookies == {
        "PHPSESSID": "abc123",
        "security": "low",
        "token": "xyz",
    }


def test_main_parse_cookie_string_empty():
    from main import parse_cookie_string

    cookies = parse_cookie_string("")
    assert cookies == {}


def test_auth_detection_ignores_non_auth_headers():
    from main import has_authentication_context

    assert has_authentication_context({}, {"User-Agent": "ctf-client"}) is False
    assert has_authentication_context({}, {"Authorization": "Bearer token"}) is True
    assert has_authentication_context({"session": "abc"}, {}) is True


def test_generic_profile_does_not_inject_juice_shop_registration_fields():
    from reasoning.react_loop import _get_fallback_hypotheses, _sanitize_steps

    generic = _get_fallback_hypotheses([], profile="generic")
    body = generic["mass_assignment_to_admin"].steps[0]["body"]
    assert body["email"].endswith("@example.com")
    assert "repeatPassword" not in body

    steps = _sanitize_steps([
        {"method": "POST", "path": "/register", "body": {"password": "x"}},
    ], profile="generic")
    assert steps[0]["body"]["email"].endswith("@example.com")
    assert "repeatPassword" not in steps[0]["body"]


def test_generic_profile_preserves_target_routes_and_login_body():
    from reasoning.react_loop import _sanitize_steps, _ensure_login_steps_have_email

    steps = _sanitize_steps([
        {"method": "POST", "path": "/login", "body": {}},
    ], findings=[], profile="generic")
    assert steps[0]["path"] == "/login"
    assert steps[0]["body"] == {}
    assert _ensure_login_steps_have_email(steps, profile="generic")[0]["body"] == {}


def test_fixture_profile_uses_fixture_fields_without_juice_shop_routes():
    from reasoning.react_loop import _sanitize_steps, _ensure_login_steps_have_email

    steps = _sanitize_steps([
        {"method": "POST", "path": "/register", "body": {"password": "x"}},
        {"method": "POST", "path": "/login", "body": {}},
    ], profile="test-fixture")
    assert steps[0]["path"] == "/register"
    assert steps[0]["body"]["password_confirmation"] == "x"
    assert "role" not in steps[0]["body"]
    login = _ensure_login_steps_have_email(
        [{"method": "POST", "path": "/login", "body": {}}],
        profile="test-fixture",
    )[0]
    assert login["body"]["username"] == "' OR 1=1--"


def test_clean_path():
    from reasoning.react_loop import _clean_path

    assert _clean_path("/login") == "/login"
    assert _clean_path("login") == "/login"
    assert _clean_path("http://127.0.0.1:8080/rest/user/login") == "/rest/user/login"
    assert _clean_path("https://target.com:3000/api/search?q=test") == "/api/search?q=test"
    assert _clean_path("") == ""
    assert _clean_path(None) is None


def test_get_model_for_provider():
    from config.settings import get_model_for_provider, DEFAULT_MODELS, LLM_PROVIDER, LLM_MODEL

    # Fallback providers must return their provider-specific default models
    for prov in ("groq", "ollama", "anthropic"):
        if prov != LLM_PROVIDER.lower():
            assert get_model_for_provider(prov) == DEFAULT_MODELS[prov]

    # Active provider honors configured LLM_MODEL
    assert get_model_for_provider(LLM_PROVIDER) == LLM_MODEL


def test_deprecated_gemini_model_is_migrated():
    from config.settings import MODEL_MIGRATIONS
    assert MODEL_MIGRATIONS["gemini-2.0-flash"] == "gemini-3.1-flash-lite"


def test_sanitize_steps_preserves_discovered_paths():
    findings = [
        {"type": "endpoint", "value": "/login", "source": "katana"},
        {"type": "endpoint", "value": "/register", "source": "katana"},
    ]
    steps = [
        {"method": "POST", "path": "/login", "body": {}},
        {"method": "POST", "path": "/register", "body": {"password": "pass"}},
    ]
    # When /login and /register are discovered, they should NOT be rewritten to Juice Shop paths
    cleaned = _sanitize_steps(steps, findings=findings)
    assert cleaned[0]["path"] == "/login"
    assert cleaned[1]["path"] == "/register"


def test_step_to_curl_safe_shell_escaping():
    from main import step_to_curl

    step = {
        "method": "POST",
        "path": "/api/search",
        "headers": {"X-Custom": "test'ing; rm -rf /"},
        "body": "'; DROP TABLE users; --",
    }
    curl_cmd = step_to_curl(step, "http://127.0.0.1:8080")
    # Verify proper shell quoting
    assert "curl" in curl_cmd
    assert "'; DROP TABLE users; --" not in curl_cmd or "\\'" in curl_cmd or "''" in curl_cmd
    assert "http://127.0.0.1:8080/api/search" in curl_cmd


def test_tfidf_fit_once_and_retrieve():
    from reasoning.agentic_loop import _fit_tfidf_model, _tfidf_retrieve

    findings = [
        {"type": "endpoint", "value": "/api/users", "source": "katana", "detail": "user management"},
        {"type": "endpoint", "value": "/rest/redirect", "source": "nuclei", "detail": "open redirect target"},
        {"type": "endpoint", "value": "/api/admin", "source": "ffuf", "detail": "administration panel"},
    ]

    vectorizer, doc_matrix = _fit_tfidf_model(findings)
    assert vectorizer is not None
    assert doc_matrix is not None

    # Retrieve using pre-fitted model
    retrieved = _tfidf_retrieve(
        findings,
        query="open redirect vulnerability to leak token",
        top_k=1,
        vectorizer=vectorizer,
        doc_matrix=doc_matrix,
    )
    assert len(retrieved) == 1
    assert retrieved[0]["value"] == "/rest/redirect"


def test_tfidf_accepts_structured_finding_detail():
    from reasoning.agentic_loop import _build_tfidf_corpus, _fit_tfidf_model

    findings = [{
        "type": "discovered_endpoint",
        "value": "/upload",
        "source": "katana_html",
        "detail": {
            "reference_kind": "form",
            "enctype": "multipart/form-data",
            "file_input_names": ["image"],
        },
    }]
    corpus = _build_tfidf_corpus(findings)
    assert "multipart/form-data" in corpus[0]
    vectorizer, matrix = _fit_tfidf_model(findings)
    assert vectorizer is not None and matrix is not None


def test_route_bound_fallback_does_not_treat_root_as_every_child_route():
    from reasoning.react_loop import _fallback_is_route_bound, _get_fallback_hypotheses

    findings = [{"type": "endpoint", "value": "http://target.test/",
                 "detail": "method=GET"}]
    fallback = _get_fallback_hypotheses(findings)["cors_misconfig_to_data_theft"]
    assert fallback.steps[0]["path"] == "/admin"
    assert _fallback_is_route_bound(fallback, findings) is False


def test_python_eval_family_binds_to_observed_code_form():
    from reasoning.react_loop import _get_fallback_hypotheses, _chain_has_signal

    findings = [{
        "type": "discovered_endpoint",
        "value": "http://example.test/execute",
        "source": "katana_html",
        "primary_class": "configuration",
        "detail": {
            "reference_kind": "form", "method": "POST", "input_names": ["code"],
            "surface_markers": ["python", "execute", "eval"],
        },
    }]
    assert _chain_has_signal("python_eval_to_rce", findings)
    hypothesis = _get_fallback_hypotheses(findings)["python_eval_to_rce"]
    assert hypothesis.steps[0]["path"] == "/execute"
    assert hypothesis.steps[0]["body"] == {"code": "2**64"}


def test_ssti_signal_ignores_generic_template_marker_on_asset():
    from reasoning.react_loop import _chain_has_signal

    findings = [{
        "type": "discovered_endpoint",
        "value": "http://example.test/static/bootstrap.css",
        "source": "katana_html",
        "detail": {"surface_markers": ["template", "code"]},
    }]
    assert _chain_has_signal("ssti_to_rce", findings) is False


def test_ssti_signal_accepts_explicit_template_route_or_field():
    from reasoning.react_loop import _chain_has_signal

    assert _chain_has_signal("ssti_to_rce", [{
        "type": "discovered_endpoint", "value": "http://example.test/render",
        "detail": {},
    }]) is True
    assert _chain_has_signal("ssti_to_rce", [{
        "type": "discovered_endpoint", "value": "http://example.test/submit",
        "detail": {"input_names": ["template"]},
    }]) is True


def test_structured_family_signals_ignore_unrelated_asset_metadata():
    from reasoning.react_loop import _chain_has_signal

    asset = {
        "type": "discovered_endpoint", "value": "http://example.test/static/app.css",
        "source": "katana_html",
        "detail": {
            "input_names": [], "file_input_names": [], "surface_markers": [
                "template", "file_input", "url", "redirect", "serialize",
            ],
        },
    }
    for family in (
        "file_upload_to_rce", "path_traversal_to_secret_leak",
        "ssrf_to_internal_metadata", "open_redirect_to_auth_theft",
        "insecure_deserialization_to_rce",
    ):
        assert _chain_has_signal(family, [asset]) is False


def test_structured_family_signals_accept_explicit_form_and_scanner_evidence():
    from reasoning.react_loop import _chain_has_signal

    assert _chain_has_signal("file_upload_to_rce", [{
        "type": "discovered_endpoint", "value": "http://example.test/submit",
        "detail": {"enctype": "multipart/form-data", "file_input_names": ["photo"]},
    }]) is True
    assert _chain_has_signal("ssrf_to_internal_metadata", [{
        "type": "discovered_endpoint", "value": "http://example.test/fetch",
        "detail": {"input_names": ["url"]},
    }]) is True
    assert _chain_has_signal("path_traversal_to_secret_leak", [{
        "type": "vulnerability", "source": "nuclei", "tags": ["path-traversal"],
    }]) is True


def test_agentic_python_eval_family_never_promotes_model_steps(monkeypatch):
    """The bounded evaluator must not let RAG replace arithmetic probes."""
    import reasoning.agentic_loop as agentic

    findings = [{
        "type": "discovered_endpoint",
        "value": "http://example.test/execute",
        "source": "katana_html",
        "primary_class": "configuration",
        "detail": {
            "reference_kind": "form", "method": "POST", "input_names": ["code"],
            "surface_markers": ["python", "execute", "eval"],
        },
    }]

    def fail_if_called(*args, **kwargs):
        raise AssertionError("python_eval_to_rce must not query the model for executable steps")

    monkeypatch.setattr(agentic, "ask_llm", fail_if_called)
    hypotheses = agentic.generate_hypotheses(
        findings, use_rag=True, use_llm=True, target_chains=["python_eval_to_rce"]
    )
    assert len(hypotheses) == 1
    assert [step["body"] for step in hypotheses[0].steps] == [
        {"code": "2**64"}, {"code": "999999*999999"}
    ]





