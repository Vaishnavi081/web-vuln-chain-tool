from types import SimpleNamespace

import pytest
import requests

import validation.validator as validator
from config.scope import ScopeContract
from reasoning.chain_contracts import validation_request_reserve


BASE = "https://authorized.example.test"
RESOURCE = BASE + "/records/record-42"


def test_idor_validation_reserve_includes_the_baseline_request():
    assert validation_request_reserve(["multi_session_idor_read"]) == 8


def _response(url, status, *, history=(), headers=None):
    prepared = requests.Request("GET", url, headers=headers or {}).prepare()
    return SimpleNamespace(
        status_code=status,
        url=url,
        request=prepared,
        history=list(history),
        headers={},
        content=b"response",
    )


@pytest.mark.parametrize("status", [401, 403])
def test_same_resource_401_or_403_from_clean_session_qualifies(monkeypatch, status):
    observed = {}
    session = requests.Session()
    session.headers.update({"Authorization": "Bearer inherited"})
    session.cookies.set("session", "inherited")

    def request(method, url, **kwargs):
        observed.update(method=method, url=url, kwargs=kwargs,
                        trust_env=session.trust_env, auth=session.auth,
                        session_headers=dict(session.headers),
                        session_cookies=session.cookies.get_dict())
        return _response(url, status, headers=kwargs.get("headers"))

    session.request = request
    monkeypatch.setattr(validator, "scoped_session", lambda *_args: session)
    scope = ScopeContract.for_target(BASE)
    try:
        event, baseline_response = validator._collect_idor_unauthenticated_baseline(
            "GET", RESOURCE, BASE, {"object_id": "record-42"},
            scope, timeout=2, verify_ssl=True, redact_values=[],
        )
        actor_response = _response(RESOURCE, 200)
        validator._mark_idor_baseline_if_same_resource(
            event, baseline_response, actor_response, "GET", BASE,
        )
    finally:
        scope.close_scanner_proxies()

    assert observed["kwargs"]["allow_redirects"] is False
    assert observed["kwargs"]["headers"] == {}
    assert observed["trust_env"] is False
    assert observed["auth"] is None
    assert observed["session_headers"] == {}
    assert observed["session_cookies"] == {}
    assert event["independent_observation"] is True
    assert event["status_code"] == status


@pytest.mark.parametrize(
    "baseline_url,baseline_status,baseline_history,actor_url,auth_override",
    [
        (RESOURCE, 200, (), RESOURCE, None),  # public same-resource response
        (BASE + "/records/other", 401, (), RESOURCE, None),  # different object
        (RESOURCE, 401, (object(),), RESOURCE, None),  # redirected baseline
        (RESOURCE, 401, (), RESOURCE, True),  # auth accidentally sent
        (RESOURCE, 401, (), BASE + "/login", None),  # actor redirected to login
        (RESOURCE, 401, (), "https://other.example.test/records/record-42", None),
    ],
)
def test_ambiguous_or_unsafe_baselines_do_not_qualify(
    baseline_url, baseline_status, baseline_history, actor_url, auth_override,
):
    event = {
        "status_code": baseline_status,
        "independent_observation": False,
        "auth_context": {
            "authorization_sent": bool(auth_override),
            "cookies_sent": False,
        },
    }
    baseline = _response(baseline_url, baseline_status, history=baseline_history)
    actor_history = (object(),) if actor_url != baseline_url and actor_url.endswith("/login") else ()
    actor = _response(actor_url, 200, history=actor_history)

    validator._mark_idor_baseline_if_same_resource(event, baseline, actor, "GET", BASE)

    assert event["independent_observation"] is False
    assert "resource_fingerprint" not in event


def test_missing_object_identity_and_mismatched_origin_are_not_requested(monkeypatch):
    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("unsafe baseline should not be sent")

    monkeypatch.setattr(validator, "scoped_session", fail_if_called)
    scope = ScopeContract.for_target(BASE)
    try:
        missing, missing_response = validator._collect_idor_unauthenticated_baseline(
            "GET", RESOURCE, BASE, {}, scope, 2, True, [],
        )
        external, external_response = validator._collect_idor_unauthenticated_baseline(
            "GET", "https://other.example.test/records/record-42", BASE,
            {"object_id": "record-42"}, scope, 2, True, [],
        )
    finally:
        scope.close_scanner_proxies()

    assert missing_response is None
    assert "object identity" in missing["reason"]
    assert external_response is None
    assert "authorized origin" in external["reason"]


def test_login_redirect_response_is_not_eligible():
    event = {"status_code": 302, "independent_observation": False,
             "auth_context": {"authorization_sent": False, "cookies_sent": False}}
    baseline = _response(RESOURCE, 302, headers={"Location": "/login"})
    actor = _response(RESOURCE, 200)

    validator._mark_idor_baseline_if_same_resource(event, baseline, actor, "GET", BASE)

    assert event["independent_observation"] is False
