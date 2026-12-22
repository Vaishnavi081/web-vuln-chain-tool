"""Tests for the chain validator's pure logic: variable substitution,
dot-path digging, and expectation checking. No network required — HTTP
responses are faked with a tiny stub.

Run with: pytest tests/ from the project root.
"""

from validation.validator import (
    _substitute, _dig, _check_expect, _normalize_target_url, _response_json_paths,
)


# ── _substitute ─────────────────────────────────────────────────────

def test_substitute_in_string():
    assert _substitute("Bearer {{token}}", {"token": "abc"}) == "Bearer abc"


def test_substitute_nested_dict_and_list():
    tmpl = {"headers": {"Authorization": "Bearer {{t}}"}, "ids": ["{{t}}", "x"]}
    out = _substitute(tmpl, {"t": "9"})
    assert out == {"headers": {"Authorization": "Bearer 9"}, "ids": ["9", "x"]}


def test_substitute_unknown_var_left_intact():
    # A missing var stays as the literal placeholder so the failure is visible.
    assert _substitute("Bearer {{missing}}", {}) == "Bearer {{missing}}"


def test_substitute_non_string_passthrough():
    assert _substitute(42, {}) == 42
    assert _substitute(None, {}) is None


def test_relative_absolute_path_resolves_against_origin_not_target_path():
    assert _normalize_target_url("/login", "http://example.test/login") == "http://example.test/login"
    assert _normalize_target_url("/profile", "http://example.test/login") == "http://example.test/profile"


# ── _dig ────────────────────────────────────────────────────────────

def test_dig_simple_path():
    assert _dig({"authentication": {"token": "T"}}, "authentication.token") == "T"


def test_dig_list_index():
    assert _dig({"data": [{"id": 5}]}, "data.0.id") == 5


def test_dig_missing_returns_none():
    assert _dig({"a": 1}, "a.b.c") is None
    assert _dig({"a": 1}, "nope") is None


# ── _check_expect ───────────────────────────────────────────────────

class _FakeResponse:
    def __init__(self, status_code=200, text="", json_data=None, headers=None, cookies=None):
        self.status_code = status_code
        self.text = text
        self._json = json_data
        self.headers = headers or {}
        self.cookies = cookies or {}

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


def _unthrottled_test_scope(target="http://test"):
    """Race-burst unit tests opt out of the live pipeline's rate cap."""
    from config.scope import ScopeContract

    scope = ScopeContract.for_target(target)
    scope.python_requests_per_second = None
    return scope


def test_response_json_paths_keep_structure_without_response_values():
    response = _FakeResponse(json_data={
        "data": {"id": 4321, "email": "private@example.test"},
        "authentication": {"token": "secret-token", "bid": 9876},
    })
    paths = _response_json_paths(response)

    assert "data.id" in paths
    assert "data.email" in paths
    assert "authentication.token" in paths
    assert "authentication.bid" in paths
    serialized = repr(paths)
    assert "4321" not in serialized
    assert "private@example.test" not in serialized
    assert "secret-token" not in serialized
    assert "9876" not in serialized


def test_expect_status_match():
    ok, _ = _check_expect(_FakeResponse(200), {"expect": {"status": 200}})
    assert ok is True
    ok, _ = _check_expect(_FakeResponse(401), {"expect": {"status": 200}})
    assert ok is False


def test_expect_status_in():
    ok, _ = _check_expect(_FakeResponse(201), {"expect": {"status_in": [200, 201]}})
    assert ok is True


def test_expect_json_has():
    r = _FakeResponse(200, json_data={"authentication": {"token": "T"}})
    ok, _ = _check_expect(r, {"expect": {"json_has": "authentication.token"}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"json_has": "authentication.missing"}})
    assert ok is False


def test_expect_body_contains():
    r = _FakeResponse(200, text="...apple...")
    ok, _ = _check_expect(r, {"expect": {"body_contains": "apple"}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"body_contains": "banana"}})
    assert ok is False


def test_expect_combined_all_must_hold():
    r = _FakeResponse(200, text="hit", json_data={"a": 1})
    ok, _ = _check_expect(r, {"expect": {"status": 200, "body_contains": "hit",
                                         "json_has": "a"}})
    assert ok is True
    # one failing clause fails the whole step
    ok, _ = _check_expect(r, {"expect": {"status": 200, "body_contains": "miss"}})
    assert ok is False


def test_expect_legacy_expect_status():
    ok, _ = _check_expect(_FakeResponse(204), {"expect_status": 204})
    assert ok is True


def test_expect_absent_falls_back_to_2xx():
    ok, _ = _check_expect(_FakeResponse(200), {})
    assert ok is True
    ok, _ = _check_expect(_FakeResponse(500), {})
    assert ok is False


def test_expect_empty_dict_falls_back_to_2xx():
    ok, _ = _check_expect(_FakeResponse(299), {"expect": {}})
    assert ok is True


# ── validate_all with fallback logic ────────────────────────────────

from reasoning.hypothesis import Hypothesis
from validation.validator import validate_all


def test_validate_all_primary_success(monkeypatch):
    h = Hypothesis(
        chain_type="test_chain",
        findings_used=[],
        reasoning="test",
        steps=[{"method": "GET", "path": "/ok"}],
        source="llm",
        fallback_steps=[{"method": "GET", "path": "/fallback"}],
    )

    def mock_validate(hypo, base_url, timeout=10):
        return True

    monkeypatch.setattr("validation.validator.validate_hypothesis", mock_validate)
    confirmed = validate_all([h], "http://test")
    assert len(confirmed) == 1
    assert confirmed[0].source == "llm"


def test_validate_all_primary_fail_fallback_success(monkeypatch):
    h = Hypothesis(
        chain_type="test_chain",
        findings_used=[],
        reasoning="test",
        steps=[{"method": "GET", "path": "/fail"}],
        source="llm",
        fallback_steps=[{"method": "GET", "path": "/ok"}],
    )

    def mock_validate(hypo, base_url, timeout=10):
        # Fail if steps are /fail, succeed if steps are /ok
        if hypo.steps and hypo.steps[0]["path"] == "/fail":
            return False
        return True

    monkeypatch.setattr("validation.validator.validate_hypothesis", mock_validate)
    confirmed = validate_all([h], "http://test")
    assert len(confirmed) == 1
    assert confirmed[0].source == "llm+fallback"
    assert confirmed[0].steps == [{"method": "GET", "path": "/ok"}]


def test_validate_all_both_fail(monkeypatch):
    h = Hypothesis(
        chain_type="test_chain",
        findings_used=[],
        reasoning="test",
        steps=[{"method": "GET", "path": "/fail1"}],
        source="llm",
        fallback_steps=[{"method": "GET", "path": "/fail2"}],
    )

    monkeypatch.setattr("validation.validator.validate_hypothesis", lambda h, b, t=10: False)
    confirmed = validate_all([h], "http://test")
    assert len(confirmed) == 0


def test_run_forge_step_unsubstituted_source_returns_false():
    from validation.validator import _run_forge_step
    raw_step = {
        "action": "forge_jwt",
        "strategy": "none",
        "source": "{{token}}",
        "bind": "forged",
    }
    context = {}  # token was never extracted
    ok = _run_forge_step(1, raw_step, context)
    assert ok is False
    assert "forged" not in context


def test_observation_markers_require_flag_shape_and_record_html_references():
    from validation.adaptive import _observation_finding

    ordinary = _observation_finding({
        "status_code": 200, "url": "https://example.test/",
        "body_preview": "The flag is hidden behind the next link.<form action='/next'><input name='q'>",
        "headers": {"Content-Type": "text/html"}, "ok": True,
    })
    assert "flag" not in ordinary["detail"]["markers"]
    assert ordinary["detail"]["discovered_references"][0]["url"] == "https://example.test/next"

    shaped = _observation_finding({
        "status_code": 200, "url": "https://example.test/",
        "body_preview": "result: uiuctf{example_value}", "headers": {}, "ok": True,
    })
    assert "flag_pattern" in shaped["detail"]["markers"]


def test_adaptive_python_eval_runs_both_independent_probes(monkeypatch):
    from validation import adaptive

    class _SessionContext:
        def __enter__(self):
            return object()

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(adaptive, "scoped_session", lambda *args, **kwargs: _SessionContext())
    calls = []

    def fake_run_steps(steps, base_url, session, **kwargs):
        step = steps[0]
        expression = step["body"]["code"]
        calls.append(expression)
        passed = expression == "999999*999999"
        kwargs["evidence"].append({
            "method": "POST", "url": f"{base_url}/execute", "status_code": 200,
            "ok": passed, "reason": "test", "assertions": [{
                "name": "body_contains", "passed": passed,
                "strength": "strong",
            }],
        })
        return passed, kwargs.get("initial_context", {})

    monkeypatch.setattr(adaptive, "_run_steps", fake_run_steps)
    hypothesis = Hypothesis(
        chain_type="python_eval_to_rce", findings_used=[], reasoning="test",
        steps=[
            {"method": "POST", "path": "/execute", "body": {"code": "2**64"}},
            {"method": "POST", "path": "/execute", "body": {"code": "999999*999999"}},
        ],
    )

    result = adaptive.run_adaptive(hypothesis, "http://example.test", repair_with_llm=True)
    assert calls == ["2**64", "999999*999999"]
    assert result.success is False
    assert hypothesis.status == "observed"
    assert len(hypothesis.evidence) == 2


def test_run_forge_step_invalid_jwt_string_returns_false():
    from validation.validator import _run_forge_step
    raw_step = {
        "action": "forge_jwt",
        "strategy": "none",
        "source": "not-a-valid-jwt",
        "bind": "forged",
    }
    context = {}
    ok = _run_forge_step(1, raw_step, context)
    assert ok is False
    assert "forged" not in context


# ── Phase 1 Enhancements: Headers, Regex, and Multi-Modal Extraction ─

def test_expect_header_has():
    r = _FakeResponse(200, headers={"Access-Control-Allow-Origin": "https://evil.com", "Server": "Apache/2.4"})
    ok, _ = _check_expect(r, {"expect": {"header_has": {"Access-Control-Allow-Origin": "evil.com"}}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"header_has": {"Server": "*"}}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"header_has": {"Location": "attacker.com"}}})
    assert ok is False


def test_header_has_assertion_record_matches_expected_substring():
    from validation.validator import _assertion_records

    response = _FakeResponse(200, headers={"Location": "https://legit.com/"})
    records = _assertion_records(
        response, {"expect": {"header_has": {"Location": "attacker.com"}}}
    )
    assert records[0]["passed"] is False


def test_expect_header_matches():
    r = _FakeResponse(302, headers={"Location": "https://attacker.com/callback?code=123"})
    ok, _ = _check_expect(r, {"expect": {"header_matches": {"Location": r"^https://attacker\.com/.*"}}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"header_matches": {"Location": r"^https://legit\.com/.*"}}})
    assert ok is False


def test_invalid_header_matches_regex_is_recorded_as_failed_assertion():
    from validation.validator import _assertion_records

    response = _FakeResponse(302, headers={"Location": "https://attacker.com/"})
    records = _assertion_records(
        response, {"expect": {"header_matches": {"Location": "["}}}
    )
    assert records[0]["passed"] is False


def test_expect_body_does_not_contain():
    r = _FakeResponse(200, text="Welcome, admin! Dashboard loaded.")
    ok, _ = _check_expect(r, {"expect": {"body_does_not_contain": ["Access Denied", "Login Required"]}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"body_does_not_contain": "Welcome"}})
    assert ok is False


def test_expect_body_regex():
    r = _FakeResponse(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
    ok, _ = _check_expect(r, {"expect": {"body_regex": r"root:.*:0:0:"}})
    assert ok is True
    ok, _ = _check_expect(r, {"expect": {"body_regex": r"admin:.*:0:0:"}})
    assert ok is False


def test_body_differs_from_prior_step_is_structural_and_strong():
    from validation.validator import _assertion_records, _check_expect

    first = type("Response", (), {"status_code": 302, "text": "redirect", "headers": {}})()
    second = type("Response", (), {"status_code": 200, "text": "account page", "headers": {}})()
    step = {"expect": {"status": 200, "body_differs_from": {"step": 1}}}
    ok, reason = _check_expect(second, step, [first])
    assert ok is True
    assert "body_differs_from step 1:True" in reason
    records = _assertion_records(second, step, [first])
    assert {item["name"]: item for item in records}["body_differs_from"]["strength"] == "strong"


def test_body_differs_from_unauthenticated_requires_same_resource_transition():
    from validation.validator import _assertion_records, _check_expect

    baseline = _FakeResponse(302, text="redirect to login")
    authenticated = _FakeResponse(200, text="account page")
    step = {
        "_unauthenticated_response": baseline,
        "expect": {"status": 200, "body_differs_from_unauthenticated": True},
    }
    ok, reason = _check_expect(authenticated, step)
    assert ok is True
    assert "body_differs_from_unauthenticated:True" in reason
    records = _assertion_records(authenticated, step)
    assert {item["name"]: item for item in records}["body_differs_from_unauthenticated"]["strength"] == "strong"

    public_same = _FakeResponse(200, text="account page")
    step["_unauthenticated_response"] = public_same
    ok, _ = _check_expect(authenticated, step)
    assert ok is False


def test_run_steps_fetches_same_url_with_fresh_baseline_session(monkeypatch):
    from validation.validator import _run_steps

    class FakeSession:
        def __init__(self, response):
            self.response = response
            self.cookies = {}

        def request(self, method, url, **kwargs):
            assert method == "GET"
            assert url == "http://example.test/profile"
            return self.response

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

    baseline_session = FakeSession(_FakeResponse(302, text="redirect to login"))
    monkeypatch.setattr(
        "validation.validator.scoped_session",
        lambda policy, component: baseline_session,
    )
    current_session = FakeSession(_FakeResponse(200, text="account page"))
    evidence = []
    ok, _ = _run_steps([
        {"method": "GET", "path": "/profile", "expect": {
            "status": 200, "body_differs_from_unauthenticated": True,
        }},
    ], "http://example.test", current_session, evidence=evidence)
    assert ok is True
    assert len(evidence) == 2
    assert evidence[0]["baseline"] is True
    assert evidence[-1]["unauthenticated_baseline"] == {
        "status_code": 302, "body_length": len("redirect to login"),
    }


def test_extract_variables_regex_and_headers():
    from validation.validator import _extract_variables
    import requests

    session = requests.Session()
    r = _FakeResponse(
        200,
        text="<html><body><input type='hidden' name='user_token' value='csrf_token_secret_123' /></body></html>",
        headers={"Set-Cookie": "PHPSESSID=session_secret_456; Path=/", "X-Powered-By": "PHP/8.1"},
        cookies={"PHPSESSID": "session_secret_456"},
    )
    raw_step = {
        "extract_regex": {
            "token": r"name=['\"]user_token['\"] value=['\"]([^'\"]+)['\"]",
        },
        "extract_header": {
            "php_version": "X-Powered-By",
        },
        "extract_cookie": {
            "sess": "PHPSESSID",
        },
    }
    context = {}
    _extract_variables(r, raw_step, context, session)

    assert context.get("token") == "csrf_token_secret_123"
    assert context.get("php_version") == "PHP/8.1"
    assert context.get("sess") == "session_secret_456"


def test_run_steps_form_encoded(monkeypatch):
    from validation.validator import _run_steps
    import requests

    recorded_kwargs = []

    def mock_request(self, method, url, **kwargs):
        recorded_kwargs.append((method, url, kwargs))
        return _FakeResponse(200, text="Success", json_data={"ok": True})

    monkeypatch.setattr(requests.Session, "request", mock_request)

    steps = [
        {
            "method": "POST",
            "path": "/login.php",
            "body_format": "form",
            "body": {"username": "admin", "password": "' OR 1=1--", "Login": "Login"},
            "expect": {"status": 200},
        }
    ]
    session = requests.Session()
    ok, ctx = _run_steps(steps, "http://127.0.0.1:8080", session)
    assert ok is True
    assert len(recorded_kwargs) == 1
    method, url, kwargs = recorded_kwargs[0]
    # Verify it used an explicit URL-encoded form body instead of JSON.
    assert "data" in kwargs
    assert kwargs["data"] == "username=admin&password=%27+OR+1%3D1--&Login=Login"
    assert "json" not in kwargs


def test_run_steps_form_encodes_boolean_as_browser_form_text(monkeypatch):
    from validation.validator import _run_steps

    recorded_kwargs = []

    def mock_request(self, method, url, **kwargs):
        recorded_kwargs.append(kwargs)
        return _FakeResponse(200, text="Invalid username or password")

    monkeypatch.setattr(requests.Session, "request", mock_request)
    ok, _ = _run_steps([{
        "method": "POST",
        "path": "/login",
        "body_format": "form",
        "body": {"username": "admin", "password": True},
        "expect": {"status": 200},
    }], "http://127.0.0.1:8080", requests.Session())
    assert ok is True
    assert recorded_kwargs[0]["data"] == "username=admin&password=True"
    assert "json" not in recorded_kwargs[0]


def test_normalize_target_url():
    from validation.validator import _normalize_target_url

    # Relative path without leading slash
    assert _normalize_target_url("admin", "http://127.0.0.1:8080") == "http://127.0.0.1:8080/admin"
    # Relative path with leading slash
    assert _normalize_target_url("/admin", "http://127.0.0.1:8080/") == "http://127.0.0.1:8080/admin"
    # Full http URL (must not duplicate scheme/host)
    assert _normalize_target_url("http://127.0.0.1:8080/admin", "http://127.0.0.1:8080") == "http://127.0.0.1:8080/admin"
    # Full https URL
    assert _normalize_target_url("https://example.com/api", "http://127.0.0.1:8080") == "https://example.com/api"
    # Empty path defaults to /
    assert _normalize_target_url("", "http://127.0.0.1:8080") == "http://127.0.0.1:8080/"


def test_get_header_ci():
    from validation.validator import _get_header_ci

    headers = {"Content-Type": "application/json", "X-Custom-Auth": "secret"}
    assert _get_header_ci(headers, "content-type") == "application/json"
    assert _get_header_ci(headers, "CONTENT-TYPE") == "application/json"
    assert _get_header_ci(headers, "x-custom-auth") == "secret"
    assert _get_header_ci(headers, "missing") is None
    assert _get_header_ci(headers, "missing", default="") == ""
    assert _get_header_ci({}, "any") is None
    assert _get_header_ci(None, "any") is None





# Confirmation regressions use the normal hypothesis entry point.
import pytest
import requests
from validation.validator import validate_hypothesis, _run_steps
from reasoning.react_loop import _get_fallback_hypotheses


@pytest.mark.parametrize("status", [200, 400, 500])
def test_ordinary_status_never_confirms_chain(monkeypatch, status):
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(status))
    hypothesis = Hypothesis("example", [], "", steps=[{
        "path": "/probe", "expect": {"status_in": [200, 400, 500]},
    }])
    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "observed"
    assert hypothesis.validated is False
    assert hypothesis.to_dict()["evidence"][0]["status_code"] == status


@pytest.mark.parametrize("chain_type", [
    "race_condition_to_privilege", "insecure_deserialization_to_rce", "ssti_to_rce",
])
def test_probe_only_families_cannot_confirm_even_with_model_assertion(monkeypatch, chain_type):
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(
        200, json_data={"success": True},
    ))
    hypothesis = Hypothesis(chain_type, [], "", steps=[{
        "path": "/probe", "confirm": {"json_equals": {"success": True}},
    }])
    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "observed"


@pytest.mark.parametrize("actual, expected_status", [("admin", "confirmed"), ("user", "suspected")])
def test_explicit_confirmation_checks_final_response(monkeypatch, actual, expected_status):
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(
        200, json_data={"role": actual},
    ))
    hypothesis = Hypothesis("example", [], "", steps=[{
        "path": "/identity", "expect": {"status": 200},
        "confirm": {"json_equals": {"role": "admin"}},
    }])
    assert validate_hypothesis(hypothesis, "http://test") is (expected_status == "confirmed")
    assert hypothesis.status == expected_status


@pytest.mark.parametrize("confirmation", [
    {"status": 200}, {"json_has": "role"}, {"body_does_not_contain": "denied"},
    {"json_equals": {}}, {"json_equals": {"role": None}},
])
def test_weak_confirmation_is_only_observed(monkeypatch, confirmation):
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(200))
    hypothesis = Hypothesis("example", [], "", steps=[{"path": "/", "confirm": confirmation}])
    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "observed"


def test_template_alternatives_try_second_after_first_failure(monkeypatch):
    calls = []
    def request(self, method, url, **kwargs):
        calls.append(kwargs["params"]["name"])
        return _FakeResponse(200, text="49" if len(calls) == 2 else "unrendered")
    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = _get_fallback_hypotheses([])["ssti_to_rce"]
    assert not validate_hypothesis(hypothesis, "http://test")
    assert len(calls) == 2
    assert hypothesis.status == "observed"
    assert [entry["ok"] for entry in hypothesis.evidence] == [False, True]


def test_template_alternatives_stop_on_first_match(monkeypatch):
    calls = []
    def request(self, method, url, **kwargs):
        calls.append(url)
        return _FakeResponse(200, text="49")
    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = _get_fallback_hypotheses([])["ssti_to_rce"]
    assert not validate_hypothesis(hypothesis, "http://test")
    assert len(calls) == 1
    assert hypothesis.status == "observed"


def test_template_alternatives_all_fail(monkeypatch):
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(200, text="unrendered"))
    hypothesis = _get_fallback_hypotheses([])["ssti_to_rce"]
    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "failed"


def test_transport_failure_is_inconclusive_and_resets_stale_state(monkeypatch):
    def request(*args, **kwargs):
        raise requests.Timeout("timeout")
    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("example", [], "", steps=[{"path": "/"}],
                            validated=True, extracted_context={"token": "old"})
    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "inconclusive"
    assert hypothesis.extracted_context == {}


def test_real_response_header_mapping():
    response = requests.Response()
    response.status_code = 302
    response.headers["Location"] = "https://example.com/"
    assert _check_expect(response, {"expect": {"header_has": {"Location": "example.com"}}})[0]


def test_exact_json_assertion_preserves_type():
    response = _FakeResponse(json_data={"value": True})
    assert not _check_expect(response, {"expect": {"json_equals": {"value": 1}}})[0]


def test_json_array_contains_matches_all_fields_on_one_item():
    body = {"data": [
        {"author": "jim@juice-sh.op", "message": "older review"},
        {"author": "jim@juice-sh.op", "message": "unique-test-marker"},
        {"author": "other@juice-sh.op", "message": "unique-test-marker"},
    ]}
    spec = {"path": "data", "match": {
        "author": "jim@juice-sh.op", "message": "unique-test-marker",
    }}
    ok, reason = _check_expect(
        _FakeResponse(json_data=body), {"expect": {"json_array_contains": spec}},
    )
    assert ok is True
    assert "json_array_contains 'data':True" in reason

    wrong_marker = {"path": "data", "match": {
        "author": "jim@juice-sh.op", "message": "not-present",
    }}
    assert not _check_expect(
        _FakeResponse(json_data=body), {"expect": {"json_array_contains": wrong_marker}},
    )[0]
    split_match_body = {"data": [
        {"author": "jim@juice-sh.op", "message": "older review"},
        {"author": "other@juice-sh.op", "message": "unique-test-marker"},
    ]}
    assert not _check_expect(
        _FakeResponse(json_data=split_match_body), {"expect": {"json_array_contains": spec}},
    )[0]
    wrong_types = {"path": "data", "match": {"author": True}}
    assert not _check_expect(
        _FakeResponse(json_data=body), {"expect": {"json_array_contains": wrong_types}},
    )[0]


def test_json_array_contains_can_confirm_final_effect(monkeypatch):
    import requests
    from reasoning.hypothesis import Hypothesis
    from validation.validator import validate_hypothesis

    body = {"data": [
        {"author": "someone-else", "message": "old"},
        {"author": "jim@juice-sh.op", "message": "unique-test-marker"},
    ]}
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(
        200, json_data=body,
    ))
    hypothesis = Hypothesis("search_generated_candidate", [], "forged author", steps=[{
        "method": "GET", "path": "/rest/products/1/reviews",
        "expect": {"status": 200},
        "confirm": {"json_array_contains": {"path": "data", "match": {
            "author": "jim@juice-sh.op", "message": "unique-test-marker",
        }}},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is True
    assert hypothesis.status == "confirmed"
    assert hypothesis.evidence[-1]["confirmation_assertions"] == [{
        "name": "json_array_contains", "passed": True, "strength": "strong",
    }]


def test_extracted_login_token_is_redacted_from_its_response_evidence(monkeypatch):
    import json
    import requests
    from reasoning.hypothesis import Hypothesis
    from validation.validator import validate_hypothesis

    token = "fixture-secret-session-token"
    responses = iter([
        _FakeResponse(200, text=json.dumps({"authentication": {"token": token}}),
                      json_data={"authentication": {"token": token}}),
        _FakeResponse(200, text="profile ok", json_data={"ok": True}),
    ])
    sent_headers = []

    def request(self, method, url, **kwargs):
        sent_headers.append(kwargs.get("headers", {}))
        return next(responses)

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("search_generated_candidate", [], "", steps=[
        {"method": "POST", "path": "/rest/user/login",
         "expect": {"json_has": "authentication.token"},
         "extract": {"token": "authentication.token"}},
        {"method": "GET", "path": "/rest/user/whoami",
         "headers": {"Authorization": "Bearer {{token}}"},
         "expect": {"status": 200}},
    ])

    validate_hypothesis(hypothesis, "http://test")

    assert sent_headers[1]["Authorization"] == f"Bearer {token}"
    assert token not in json.dumps(hypothesis.evidence)
    assert token not in json.dumps(hypothesis.to_dict())
    assert "token" not in hypothesis.extracted_context
    assert "[REDACTED]" in hypothesis.evidence[0]["body_preview"]


def test_observed_backup_retained_in_report(monkeypatch):
    responses = iter([_FakeResponse(403), _FakeResponse(200)])
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: next(responses))
    hypothesis = Hypothesis("example", [], "", steps=[{"path": "/primary"}],
                            fallback_steps=[{"path": "/backup"}])
    assert validate_all([hypothesis], "http://test") == []
    assert hypothesis.status == "observed"
    assert len(hypothesis.evidence) == 2


def test_unresolved_dependency_stops_before_network(monkeypatch):
    called = []
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: called.append(1))
    hypothesis = Hypothesis("example", [], "", steps=[{
        "method": "GET", "path": "/users/{{missing_id}}",
    }])
    assert not validate_hypothesis(hypothesis, "http://test")
    assert called == []
    assert hypothesis.status == "inconclusive"
    assert "missing_id" in hypothesis.validation_reason


def test_exact_placeholder_keeps_json_type(monkeypatch):
    from validation.validator import _substitute
    assert _substitute({"admin": "{{is_admin}}"}, {"is_admin": False}) == {"admin": False}


def test_each_hypothesis_gets_isolated_session(monkeypatch):
    observed = []
    def request(self, method, url, **kwargs):
        observed.append(dict(self.cookies))
        return _FakeResponse(200)
    monkeypatch.setattr(requests.Session, "request", request)
    first = Hypothesis("one", [], "", steps=[{"path": "/", "extract_cookie": {"a": "A"}}])
    second = Hypothesis("two", [], "", steps=[{"path": "/"}])
    validate_hypothesis(first, "http://test")
    validate_hypothesis(second, "http://test")
    assert observed == [{}, {}]


def test_adaptive_executor_updates_context_between_steps(monkeypatch):
    from validation.adaptive import run_adaptive

    responses = iter([
        _FakeResponse(200, json_data={"data": {"token": "abc"}}),
        _FakeResponse(200, json_data={"role": "admin"}),
    ])
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: next(responses))
    hypothesis = Hypothesis("adaptive", [], "", steps=[
        {"method": "POST", "path": "/login", "extract": {"token": "data.token"}},
        {"method": "GET", "path": "/admin", "headers": {"Authorization": "Bearer {{token}}"},
         "confirm": {"json_equals": {"role": "admin"}}},
    ])
    result = run_adaptive(hypothesis, "http://test")
    assert result.success is True
    assert hypothesis.status == "confirmed"
    assert hypothesis.extracted_context["token"] == "abc"
    assert len(result.findings) == 2


def test_executor_discovers_references_beyond_body_preview(monkeypatch):
    from validation.validator import _run_steps

    long_body = "x" * 1200 + "<form method='post' action='/next'><input name='q'></form>"
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: _FakeResponse(
        200, text=long_body, headers={"Content-Type": "text/html"}
    ))
    evidence = []
    ok, _ = _run_steps([{"method": "GET", "path": "/"}], "http://test", requests.Session(), evidence=evidence)
    assert ok is True
    assert len(evidence[0]["body_preview"]) == 1000
    assert evidence[0]["discovered_references"] == [{
        "kind": "form", "url": "http://test/next", "method": "POST", "input_names": ["q"],
        "enctype": "", "file_input_names": []
    }]


def test_executor_encodes_bounded_multipart_file_description(monkeypatch):
    from validation.validator import _run_steps

    captured = []
    monkeypatch.setattr(requests.Session, "request", lambda self, method, url, **kwargs: (
        captured.append(kwargs) or _FakeResponse(201)
    ))
    evidence = []
    ok, _ = _run_steps([{
        "method": "POST", "path": "/upload.php",
        "files": {"image": {"filename": "canary.txt", "content": "CANARY",
                              "content_type": "text/plain"}},
        "expect": {"status": 201},
    }], "http://test", requests.Session(), evidence=evidence)
    assert ok is True
    assert captured[0]["files"]["image"] == ("canary.txt", b"CANARY", "text/plain")


def test_adaptive_executor_does_not_retry_mutating_step(monkeypatch):
    from validation.adaptive import run_adaptive

    calls = []
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: (
        calls.append(k) or _FakeResponse(415)
    ))
    hypothesis = Hypothesis("adaptive", [], "", steps=[
        {"method": "POST", "path": "/submit", "body": {"x": 1},
         "body_format": "json", "expect": {"status": 200}},
    ])
    result = run_adaptive(hypothesis, "http://test")
    assert result.success is False
    assert len(calls) == 1


def test_adaptive_executor_retries_safe_failure_on_discovered_link(monkeypatch):
    from validation.adaptive import run_adaptive

    responses = iter([
        _FakeResponse(200, text='<a href="/actual">continue</a>', headers={"Content-Type": "text/html"}),
        _FakeResponse(404, text="missing"),
        _FakeResponse(200, json_data={"role": "admin"}),
    ])
    calls = []

    def request(self, method, url, **kwargs):
        calls.append((method, url))
        return next(responses)

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("adaptive", [], "", steps=[
        {"method": "GET", "path": "/landing"},
        {"method": "GET", "path": "/admin", "confirm": {"json_equals": {"role": "admin"}}},
    ])
    result = run_adaptive(hypothesis, "http://test", max_repairs=1)
    assert result.success is True
    assert calls == [
        ("GET", "http://test/landing"),
        ("GET", "http://test/admin"),
        ("GET", "http://test/actual"),
    ]
    assert hypothesis.steps[1]["path"] == "http://test/actual"


def test_adaptive_executor_does_not_cross_methods_for_discovered_forms(monkeypatch):
    from validation.adaptive import run_adaptive

    responses = iter([
        _FakeResponse(200, text='<form method="post" action="/submit"><input name="q"></form>',
                      headers={"Content-Type": "text/html"}),
        _FakeResponse(404, text="missing"),
    ])
    calls = []
    monkeypatch.setattr(requests.Session, "request", lambda self, method, url, **kwargs: (
        calls.append((method, url)) or next(responses)
    ))
    hypothesis = Hypothesis("adaptive", [], "", steps=[
        {"method": "GET", "path": "/landing"},
        {"method": "GET", "path": "/admin", "expect": {"status": 200}},
    ])
    result = run_adaptive(hypothesis, "http://test", max_repairs=1)
    assert result.success is False
    assert calls == [("GET", "http://test/landing"), ("GET", "http://test/admin")]


def test_adaptive_executor_repairs_safe_read_format(monkeypatch):
    from validation.adaptive import run_adaptive

    calls = []
    def request(self, method, url, **kwargs):
        calls.append(kwargs)
        return _FakeResponse(415 if len(calls) == 1 else 200, json_data={"ok": True})
    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("adaptive", [], "", steps=[
        {"method": "GET", "path": "/search", "body": {"q": "x"},
         "body_format": "json", "expect": {"status": 200}},
    ])
    result = run_adaptive(hypothesis, "http://test")
    assert result.success is False
    assert len(calls) == 2
    assert calls[1]["data"] == "q=x"


def test_adaptive_executor_uses_one_bounded_llm_repair(monkeypatch):
    from validation.adaptive import run_adaptive

    responses = iter([
        _FakeResponse(404, text="missing"),
        _FakeResponse(200, json_data={"role": "admin"}),
    ])
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: next(responses))
    monkeypatch.setattr(
        "validation.adaptive.ask_llm",
        lambda *a, **k: '{"reasoning":"use the discovered route", "steps":['
                          '{"method":"GET","path":"/actual",'
                          '"expect":{"status":200},'
                          '"confirm":{"json_equals":{"role":"admin"}}}]}'
    )
    hypothesis = Hypothesis("adaptive", [{"type": "endpoint", "value": "/actual"}], "", steps=[
        {"method": "GET", "path": "/missing", "expect": {"status": 200}},
    ])
    result = run_adaptive(hypothesis, "http://test", repair_with_llm=True)
    assert result.success is True
    assert hypothesis.status == "confirmed"
    assert hypothesis.steps[0]["path"] == "/actual"


def test_jwt_chain_stops_when_ordinary_token_already_has_protected_access(monkeypatch):
    from validation.principal_controls import ensure_chain_controls

    calls = []
    def request(self, method, url, **kwargs):
        calls.append((method, url))
        if url.endswith("/login"):
            return _FakeResponse(200, json_data={"token": "ordinary-token"})
        return _FakeResponse(200, json_data={"role": "admin"})

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("jwt_forgery_to_admin", [], "", steps=ensure_chain_controls(
        "jwt_forgery_to_admin", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"token": "token"}},
            {"action": "forge_jwt", "strategy": "none", "source": "{{token}}",
             "bind": "forged_token", "overrides": {"role": "admin"}},
            {"method": "GET", "path": "/admin",
             "headers": {"Authorization": "Bearer {{forged_token}}"},
             "expect": {"status": 200},
             "confirm": {"json_equals": {"role": "admin"}}},
        ],
    ))

    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "inconclusive"
    assert "already accessed" in hypothesis.validation_reason
    assert calls == [
        ("POST", "http://test/login"),
        ("GET", "http://test/admin"),
    ]


def test_concurrent_burst_confirms_race_condition_on_multi_success(monkeypatch):
    def fake_request(_self, _method, _url, **_kwargs):
        return _FakeResponse(200, json_data={"redeemed": True})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst",
        "method": "POST",
        "path": "/redeem",
        "concurrency": 4,
        "min_success": 2,
        "body": {"code": "TESTRACE"},
        "expect": {"status_in": [200, 201]},
        "confirm": {"json_equals": {"redeemed": True}},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is True
    assert hypothesis.status == "confirmed"
    entry = hypothesis.evidence[0]
    assert entry["action"] == "concurrent_burst"
    assert entry["concurrency"] == 4
    assert entry["success_count"] == 4
    assert entry["confirmation_ok"] is True
    assert entry["confirmation_assertions"][0]["passed"] is True
    assert entry["confirmation_assertions"][0]["name"] == "concurrent_effect_check"


def test_concurrent_burst_status_only_is_observation(monkeypatch):
    def fake_request(_self, _method, _url, **_kwargs):
        return _FakeResponse(200, json_data={"redeemed": True})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 2, "min_success": 1, "expect": {"status": 200},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assert hypothesis.status == "observed"
    assert hypothesis.evidence[0]["confirmation_ok"] is False
    assert "confirmation_assertions" not in hypothesis.evidence[0]


def test_guided_race_fallback_is_one_request_and_remains_e0(monkeypatch):
    from reasoning.react_loop import _get_fallback_hypotheses
    from validation.evidence import evidence_assessment

    calls = []

    def fake_request(_self, method, url, **_kwargs):
        calls.append((method, url))
        return _FakeResponse(201, json_data={"accepted": True})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    hypothesis = _get_fallback_hypotheses([{
        "type": "endpoint", "value": "http://test/api/redeem",
        "detail": {"method": "POST"},
    }])["race_condition_to_privilege"]

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assessment = evidence_assessment(hypothesis.evidence, status=hypothesis.status)
    assert len(calls) == 1
    assert hypothesis.steps[0].get("action") is None
    assert hypothesis.status == "observed"
    assert assessment["grade"] == "E0"


def test_one_confirmed_response_cannot_satisfy_burst_effect_threshold(monkeypatch):
    import threading
    lock = threading.Lock()
    calls = {"count": 0}

    def fake_request(_self, _method, _url, **_kwargs):
        with lock:
            calls["count"] += 1
            confirmed = calls["count"] == 1
        return _FakeResponse(200, json_data={"redeemed": confirmed})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 2, "min_success": 1, "expect": {"status": 200},
        "confirm": {"json_equals": {"redeemed": True}},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assert hypothesis.status == "suspected"
    entry = hypothesis.evidence[0]
    assert entry["success_count"] == 2
    assert entry["confirm_count"] == 1
    assert entry["confirmation_ok"] is False
    assert entry["confirmation_assertions"][0]["passed"] is False


def test_concurrent_burst_rate_limit_is_inconclusive_without_requests(monkeypatch):
    from config.scope import ScopeContract

    def unexpected_request(*_args, **_kwargs):
        raise AssertionError("rate-limited burst must not send requests")

    monkeypatch.setattr(requests.Session, "request", unexpected_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 2, "min_success": 2, "expect": {"status": 200},
        "confirm": {"json_equals": {"redeemed": True}},
    }])
    scope = ScopeContract.for_target("http://test")
    scope.python_requests_per_second = 2.0

    assert validate_hypothesis(hypothesis, "http://test", scope=scope) is False
    assert hypothesis.status == "inconclusive"
    assert hypothesis.evidence[0]["error"] == "rate_limited_burst"
    assert scope.summary()["python_http_requests"] == 0


def test_adaptive_burst_inherits_scope_rate_limit(monkeypatch):
    from config.scope import ScopeContract
    from validation.adaptive import run_adaptive

    def unexpected_request(*_args, **_kwargs):
        raise AssertionError("rate-limited burst must not send requests")

    monkeypatch.setattr(requests.Session, "request", unexpected_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 2, "min_success": 2, "expect": {"status": 200},
        "confirm": {"json_equals": {"redeemed": True}},
    }])
    scope = ScopeContract.for_target("http://test")
    scope.python_requests_per_second = 2.0

    assert run_adaptive(hypothesis, "http://test", scope=scope).success is False
    assert hypothesis.status == "inconclusive"
    assert hypothesis.evidence[0]["error"] == "rate_limited_burst"
    assert scope.summary()["python_http_requests"] == 0


def test_invalid_burst_bounds_fail_closed_without_requests(monkeypatch):
    def unexpected_request(*_args, **_kwargs):
        raise AssertionError("invalid burst must not send requests")

    monkeypatch.setattr(requests.Session, "request", unexpected_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 100, "min_success": 2, "expect": {"status": 200},
    }])

    assert validate_hypothesis(hypothesis, "http://test") is False
    assert hypothesis.status == "inconclusive"
    assert hypothesis.evidence[0]["error"] == "invalid_step"


def test_burst_cannot_confirm_unrelated_chain_in_both_executors(monkeypatch):
    from validation.adaptive import run_adaptive

    monkeypatch.setattr(
        requests.Session, "request",
        lambda *_args, **_kwargs: _FakeResponse(200, json_data={"redeemed": True}),
    )
    steps = [{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 2, "min_success": 2, "expect": {"status": 200},
        "confirm": {"json_equals": {"redeemed": True}},
    }]
    direct = Hypothesis("example_family", [], "", steps=steps)
    adaptive = Hypothesis("example_family", [], "", steps=steps)

    assert validate_hypothesis(
        direct, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assert direct.status == "observed"
    assert run_adaptive(
        adaptive, "http://test", scope=_unthrottled_test_scope(),
    ).success is False
    assert adaptive.status == "observed"


def test_concurrent_burst_fails_when_below_min_success(monkeypatch):
    import threading
    lock = threading.Lock()
    counter = {"n": 0}

    def fake_request(_self, _method, _url, **_kwargs):
        with lock:
            counter["n"] += 1
            idx = counter["n"]
        return _FakeResponse(200 if idx == 1 else 409, json_data={"ok": idx == 1})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst",
        "method": "POST",
        "path": "/redeem",
        "concurrency": 4,
        "min_success": 2,
        "expect": {"status": 200},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assert hypothesis.status == "failed"
    assert hypothesis.evidence[0]["success_count"] == 1
    assert hypothesis.evidence[0]["ok"] is False


def test_concurrent_burst_checks_confirm_separately_from_expect(monkeypatch):
    def fake_request(_self, _method, _url, **_kwargs):
        return _FakeResponse(200, json_data={"redeemed": False})

    monkeypatch.setattr(requests.Session, "request", fake_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst",
        "method": "POST",
        "path": "/redeem",
        "concurrency": 3,
        "min_success": 2,
        "expect": {"status": 200},
        "confirm": {"json_equals": {"redeemed": True}},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assert hypothesis.status == "suspected"
    assert hypothesis.evidence[0]["ok"] is True
    assert hypothesis.evidence[0]["confirmation_ok"] is False
    assert hypothesis.evidence[0]["confirmation_assertions"][0]["passed"] is False
    assert hypothesis.evidence[0]["confirmation_assertions"][0]["name"] == "concurrent_effect_check"


def test_burst_worker_sessions_close_after_transport_failure(monkeypatch):
    closed = []
    real_close = requests.Session.close

    def track_close(session):
        closed.append(session)
        real_close(session)

    def fail_request(_self, _method, _url, **_kwargs):
        raise requests.ConnectionError("fixture unavailable")

    monkeypatch.setattr(requests.Session, "close", track_close)
    monkeypatch.setattr(requests.Session, "request", fail_request)
    hypothesis = Hypothesis("race_condition_to_privilege", [], "", steps=[{
        "action": "concurrent_burst", "method": "POST", "path": "/redeem",
        "concurrency": 3, "min_success": 2, "expect": {"status": 200},
    }])

    assert validate_hypothesis(
        hypothesis, "http://test", scope=_unthrottled_test_scope(),
    ) is False
    assert hypothesis.status == "inconclusive"
    assert len(closed) == 4  # three workers plus the enclosing validator session


def test_jwt_chain_confirms_from_a_regular_session_baseline(monkeypatch):
    from validation.principal_controls import ensure_chain_controls
    from validation.jwt_forge import forge_none

    calls = []
    ordinary_token = forge_none({"role": "user"})

    def request(self, method, url, **kwargs):
        calls.append((method, url, (kwargs.get("headers") or {}).get("Authorization")))
        if url.endswith("/login"):
            return _FakeResponse(200, json_data={"token": ordinary_token})
        if (kwargs.get("headers") or {}).get("Authorization") == f"Bearer {ordinary_token}":
            return _FakeResponse(403, json_data={"error": "forbidden"})
        return _FakeResponse(200, json_data={"role": "admin"})

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("jwt_forgery_to_admin", [], "", steps=ensure_chain_controls(
        "jwt_forgery_to_admin", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"token": "token"}},
            {"action": "forge_jwt", "strategy": "none", "source": "{{token}}",
             "bind": "forged_token", "overrides": {"role": "admin"}},
            {"method": "GET", "path": "/admin",
             "headers": {"Authorization": "Bearer {{forged_token}}"},
             "expect": {"status": 200},
             "confirm": {"json_equals": {"role": "admin"}}},
        ],
    ))

    assert validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "confirmed"
    assert calls[1][1] == calls[2][1] == "http://test/admin"
    assert calls[1][2] == f"Bearer {ordinary_token}"
    assert calls[-1][2] != f"Bearer {ordinary_token}"
    assert hypothesis.evidence[-1]["confirmation_ok"] is True


def test_jwt_chain_rejects_control_for_a_different_protected_resource(monkeypatch):
    from validation.principal_controls import ensure_chain_controls

    calls = []
    monkeypatch.setattr(requests.Session, "request", lambda *a, **k: calls.append(a))
    steps = ensure_chain_controls("jwt_forgery_to_admin", [
        {"method": "POST", "path": "/login", "extract": {"token": "token"}},
        {"action": "forge_jwt", "source": "{{token}}", "bind": "forged_token"},
        {"method": "GET", "path": "/admin",
         "headers": {"Authorization": "Bearer {{forged_token}}"},
         "confirm": {"json_equals": {"role": "admin"}}},
    ])
    steps[-1]["path"] = "/different-protected-resource"
    hypothesis = Hypothesis("jwt_forgery_to_admin", [], "", steps=steps)

    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "inconclusive"
    assert calls == []


@pytest.mark.parametrize("owner_id, expected_status", [(2, "confirmed"), (1, "suspected")])
def test_idor_chain_confirms_only_when_owner_differs_from_principal(monkeypatch, owner_id, expected_status):
    from validation.principal_controls import ensure_chain_controls

    calls = []
    def request(self, method, url, **kwargs):
        calls.append((method, url))
        if url.endswith("/login"):
            return _FakeResponse(200, json_data={
                "principal": {"id": 1, "role": "user"},
            })
        return _FakeResponse(200, json_data={"object": {"ownerId": owner_id}})

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("idor_to_account_takeover", [], "", steps=ensure_chain_controls(
        "idor_to_account_takeover", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"principal_id": "principal.id", "principal_role": "principal.role"}},
            {"method": "GET", "path": "/objects/2", "expect": {"status": 200},
             "confirm": {"json_not_equals": {"object.ownerId": "{{principal_id}}"}}},
        ],
    ))

    result = validate_hypothesis(hypothesis, "http://test")
    assert result is (expected_status == "confirmed")
    assert hypothesis.status == expected_status
    assert calls == [
        ("POST", "http://test/login"),
        ("GET", "http://test/objects/2"),
    ]


@pytest.mark.parametrize("role", ["admin", "moderator", "ROLE_ADMIN"])
def test_idor_chain_stops_before_object_request_for_non_regular_principal(monkeypatch, role):
    from validation.principal_controls import ensure_chain_controls

    calls = []
    def request(self, method, url, **kwargs):
        calls.append((method, url))
        return _FakeResponse(200, json_data={
            "principal": {"id": 1, "role": role},
        })

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("idor_to_account_takeover", [], "", steps=ensure_chain_controls(
        "idor_to_account_takeover", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"principal_id": "principal.id", "principal_role": "principal.role"}},
            {"method": "GET", "path": "/objects/2", "expect": {"status": 200},
             "confirm": {"json_not_equals": {"object.ownerId": "{{principal_id}}"}}},
        ],
    ))

    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "inconclusive"
    assert calls == [("POST", "http://test/login")]


def test_idor_chain_with_unknown_principal_role_stays_inconclusive(monkeypatch):
    from validation.principal_controls import ensure_chain_controls

    calls = []

    def request(self, method, url, **kwargs):
        calls.append((method, url))
        return _FakeResponse(200, json_data={
            "principal": {"id": 1, "role": "tenant-specific-tier-4"},
        })

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("idor_to_account_takeover", [], "", steps=ensure_chain_controls(
        "idor_to_account_takeover", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"principal_id": "principal.id", "principal_role": "principal.role"}},
            {"method": "GET", "path": "/objects/2", "expect": {"status": 200},
             "confirm": {"json_not_equals": {"object.ownerId": "{{principal_id}}"}}},
        ],
    ))

    assert not validate_hypothesis(hypothesis, "http://test")
    assert hypothesis.status == "inconclusive"
    assert "not in the generic role hierarchy" in hypothesis.validation_reason
    assert calls == [("POST", "http://test/login")]


def test_adaptive_jwt_repair_cannot_switch_protected_resource(monkeypatch):
    from validation import adaptive
    from validation.principal_controls import ensure_chain_controls
    from validation.jwt_forge import forge_none

    calls = []
    ordinary_token = forge_none({"role": "user"})

    def request(self, method, url, **kwargs):
        auth = (kwargs.get("headers") or {}).get("Authorization")
        calls.append((method, url, auth))
        if url.endswith("/login"):
            return _FakeResponse(200, json_data={"token": ordinary_token})
        if auth == f"Bearer {ordinary_token}":
            return _FakeResponse(403, json_data={"error": "forbidden"})
        if url.endswith("/admin"):
            return _FakeResponse(404, json_data={"error": "not found"})
        return _FakeResponse(200, json_data={"role": "admin"})

    monkeypatch.setattr(requests.Session, "request", request)
    monkeypatch.setattr(adaptive, "_discovered_retry_candidates",
                        lambda step, observation, discovered, attempted_urls: [
                            {**step, "path": "/different-admin-resource"},
                        ])
    hypothesis = Hypothesis("jwt_forgery_to_admin", [], "", steps=ensure_chain_controls(
        "jwt_forgery_to_admin", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"token": "token"}},
            {"action": "forge_jwt", "strategy": "none", "source": "{{token}}",
             "bind": "forged_token", "overrides": {"role": "admin"}},
            {"method": "GET", "path": "/admin",
             "headers": {"Authorization": "Bearer {{forged_token}}"},
             "expect": {"status": 200},
             "confirm": {"json_equals": {"role": "admin"}}},
        ],
    ))

    result = adaptive.run_adaptive(hypothesis, "http://test", max_repairs=1)
    assert result.success is False
    assert hypothesis.status == "inconclusive"
    assert "does not match the denied-access control resource" in hypothesis.validation_reason
    assert [call[1] for call in calls] == [
        "http://test/login", "http://test/admin", "http://test/admin",
    ]


def test_adaptive_jwt_chain_does_not_repair_past_successful_ordinary_access(monkeypatch):
    from validation.adaptive import run_adaptive
    from validation.principal_controls import ensure_chain_controls

    calls = []
    def request(self, method, url, **kwargs):
        calls.append((method, url))
        return (_FakeResponse(200, json_data={"token": "ordinary-token"})
                if url.endswith("/login") else _FakeResponse(200, json_data={"role": "admin"}))

    monkeypatch.setattr(requests.Session, "request", request)
    hypothesis = Hypothesis("jwt_forgery_to_admin", [], "", steps=ensure_chain_controls(
        "jwt_forgery_to_admin", [
            {"method": "POST", "path": "/login", "expect": {"status": 200},
             "extract": {"token": "token"}},
            {"action": "forge_jwt", "strategy": "none", "source": "{{token}}",
             "bind": "forged_token", "overrides": {"role": "admin"}},
            {"method": "GET", "path": "/admin",
             "headers": {"Authorization": "Bearer {{forged_token}}"},
             "expect": {"status": 200},
             "confirm": {"json_equals": {"role": "admin"}}},
        ],
    ))

    result = run_adaptive(hypothesis, "http://test", max_repairs=1)
    assert result.success is False
    assert hypothesis.status == "inconclusive"
    assert "already accessed" in hypothesis.validation_reason
    assert calls == [
        ("POST", "http://test/login"),
        ("GET", "http://test/admin"),
    ]
