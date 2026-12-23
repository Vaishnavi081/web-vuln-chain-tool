from threading import Thread
import yaml

from fixtures.positive_chain.server import PositiveMassAssignmentServer
from fixtures.positive_chain.portable_idor import PortableIdorServer
from config.profiles import get_profile
from reasoning import agentic_loop
from reasoning.react_loop import generate_hypotheses
from validation.adaptive import run_adaptive
from validation.evidence import evidence_assessment
from validation.validator import validate_hypothesis


def test_mass_assignment_chain_confirms_on_local_positive_fixture():
    server = PositiveMassAssignmentServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    findings = [
        {
            "type": "endpoint", "value": f"{base_url}/register", "source": "fixture",
            "detail": {"method": "POST", "content_type": "application/json",
                       "body_shape": "json", "body_fields": [
                           "email", "password", "password_confirmation"]},
        },
        {
            "type": "endpoint", "value": f"{base_url}/login", "source": "fixture",
            "detail": {"method": "POST", "content_type": "application/json",
                       "body_shape": "json", "body_fields": ["email", "password"]},
        },
        {
            "type": "hidden_endpoint", "value": f"{base_url}/admin", "source": "fixture",
            "detail": {"method": "GET"}, "response_context": {"status": 401,
                                                                "media_type": "application/json"},
        },
    ]
    try:
        hypotheses = generate_hypotheses(
            findings, target_chains=["mass_assignment_to_admin"],
            profile="test-fixture", use_llm=False,
        )
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert hypothesis.steps[0]["body"]["role"] == "admin"
        assert "isAdmin" not in hypothesis.steps[0]["body"]
        assert hypothesis.steps[0]["expect"]["json_equals"] == {"data.role": "admin"}
        assert [step["path"] for step in hypothesis.steps] == ["/register", "/login", "/admin"]

        assert validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "confirmed"
        assert hypothesis.evidence[-1]["confirmation_ok"] is True

        adaptive_hypothesis = generate_hypotheses(
            findings, target_chains=["mass_assignment_to_admin"],
            profile="test-fixture", use_llm=False,
        )[0]
        adaptive_result = run_adaptive(
            adaptive_hypothesis, base_url, profile="test-fixture",
            continuation_policy="deterministic",
        )
        assert adaptive_result.success
        assert adaptive_hypothesis.status == "confirmed"
        assert adaptive_hypothesis.validation_reason == "Explicit final-effect assertions passed"
        assert evidence_assessment(adaptive_hypothesis.evidence,
                                   status=adaptive_hypothesis.status)["grade"] == "E2"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_registration_only_evidence_does_not_create_a_complete_chain_hypothesis():
    server = PositiveMassAssignmentServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    findings = [{
        "type": "endpoint", "value": f"{base_url}/register", "source": "fixture",
        "detail": {"method": "POST", "content_type": "application/json",
                   "body_shape": "json", "body_fields": [
                       "email", "password", "password_confirmation"]},
    }]
    try:
        hypotheses = generate_hypotheses(
            findings, target_chains=["mass_assignment_to_admin"],
            profile="test-fixture", use_llm=False,
        )
        assert hypotheses == []
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_mass_assignment_contract_does_not_confirm_when_privilege_is_ignored():
    server = PositiveMassAssignmentServer(
        ("127.0.0.1", 0), allow_privilege_assignment=False,
    )
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    findings = [
        {"type": "endpoint", "value": f"{base_url}/register", "source": "fixture",
         "detail": {"method": "POST", "body_fields": [
             "email", "password", "password_confirmation", "role"]}},
        {"type": "endpoint", "value": f"{base_url}/login", "source": "fixture",
         "detail": {"method": "POST", "body_fields": ["email", "password"]}},
        {"type": "endpoint", "value": f"{base_url}/admin", "source": "fixture",
         "detail": {"method": "GET"}},
    ]
    try:
        hypotheses = generate_hypotheses(
            findings, target_chains=["mass_assignment_to_admin"],
            profile="test-fixture", use_llm=False,
        )
        assert len(hypotheses) == 1
        assert validate_hypothesis(hypotheses[0], base_url) is False
        assert hypotheses[0].status != "confirmed"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def _idor_findings(base_url):
    routes = [
        ("POST", "/register"), ("POST", "/login"),
        ("POST", "/objects"), ("GET", "/objects/{object_id}"),
    ]
    return [{"type": "endpoint", "value": base_url + path,
             "source": "fixture", "detail": {"method": method}}
            for method, path in routes]


def test_multi_session_idor_confirms_owner_marked_read_with_two_regular_users():
    server = PositiveMassAssignmentServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    try:
        hypotheses = generate_hypotheses(
            _idor_findings(base_url), target_chains=["multi_session_idor_read"],
            profile="test-fixture", use_llm=False,
        )
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert [step["step_id"] for step in hypothesis.steps] == [
            "OWNER-REGISTER", "OWNER-LOGIN", "OWNER-CREATE", "OWNER-READ",
            "ACTOR-REGISTER", "ACTOR-LOGIN", "ACTOR-READ",
        ]
        assert hypothesis.steps[-1]["confirm"] == {
            "json_equals": {"ownerId": "{{owner_id}}", "label": "{{owner_marker}}"},
            "json_not_equals": {"ownerId": "{{principal_id}}"},
        }

        assert validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "confirmed"
        assert hypothesis.evidence[-1]["confirmation_ok"] is True
        assert hypothesis.evidence[-1]["confirmation_assertions"]
        assert hypothesis.evidence[3]["status_code"] == 200
        baseline = hypothesis.evidence[-2]
        actor_read = hypothesis.evidence[-1]
        assert baseline["baseline_kind"] == "unauthenticated_same_resource"
        assert baseline["status_code"] == 401
        assert baseline["independent_observation"] is True
        assert baseline["auth_context"]["authorization_sent"] is False
        assert baseline["auth_context"]["cookies_sent"] is False
        assert baseline["auth_context"]["inherited_session"] is False
        assert baseline["resource_fingerprint"] == actor_read["resource_fingerprint"]
        assert evidence_assessment(hypothesis.evidence, status=hypothesis.status)["grade"] == "E2"
        assert hypothesis.principal_context["principal_role"] == "customer"
        assert "owner_password" not in hypothesis.to_dict()
        assert hypothesis.runtime_secrets == {}
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_agentic_multi_session_idor_preserves_profile_credentials_and_confirms(monkeypatch):
    """The RAG path must retain the fallback's runtime-only account values."""
    server = PositiveMassAssignmentServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    def reject_model_call(*_args, **_kwargs):
        raise AssertionError("limited chain generation must not call the model")

    monkeypatch.setattr(agentic_loop, "ask_llm", reject_model_call)
    monkeypatch.setattr(agentic_loop, "LLM_RATE_LIMIT_DELAY", 0)
    monkeypatch.setattr(agentic_loop, "retrieve_guidance", lambda *_args, **_kwargs: [])

    try:
        hypotheses = agentic_loop.generate_hypotheses(
            _idor_findings(base_url), target_chains=["multi_session_idor_read"],
            profile="test-fixture", use_rag=True, use_llm=True,
        )
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert hypothesis.runtime_secrets.keys() >= {
            "owner_identity", "owner_password", "actor_identity", "actor_password",
            "owner_marker",
        }
        assert "owner_identity" not in hypothesis.to_dict()

        assert validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "confirmed"
        assert hypothesis.evidence[-1]["confirmation_ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_multi_session_idor_does_not_confirm_when_owner_check_blocks_actor():
    server = PositiveMassAssignmentServer(("127.0.0.1", 0))
    server.enforce_object_owner = True
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    try:
        hypotheses = generate_hypotheses(
            _idor_findings(base_url), target_chains=["multi_session_idor_read"],
            profile="test-fixture", use_llm=False,
        )
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert not validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "failed"
        assert hypothesis.evidence[-1]["status_code"] == 403
        assert hypothesis.evidence[-1].get("confirmation_ok") is not True
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_custom_profile_reuses_the_idor_workflow_on_a_second_application(tmp_path):
    profile_file = tmp_path / "portable-profile.yaml"
    profile_file.write_text(yaml.safe_dump({
        "adapter": "portable-lab",
        "registration_domain": "example.test",
        "registration_repeat_field": None,
        "idor_workflow": {
            "register_path": "/accounts", "login_path": "/sessions",
            "create_mode": "request",
            "create_path": "/records", "object_path": "/records/{record_id}",
            "identity_field": "email", "password_field": "password",
            "identity_template": "portable-{run}-{principal}@example.test",
            "auth_header": "Authorization", "auth_prefix": "Bearer ",
            "token_path": "session.token",
            "registration_id_path": "account.id", "principal_id_source": "login",
            "principal_id_path": "session.account.id",
            "principal_role_path": "session.account.role",
            "object_id_path": "record.id", "owner_id_path": "record.owner.accountId",
            "marker_path": "record.tag", "marker_field": "tag",
        },
    }))
    assert get_profile(str(profile_file))["adapter"] == "portable-lab"

    server = PortableIdorServer(("127.0.0.1", 0))
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    routes = [("POST", "/accounts"), ("POST", "/sessions"),
              ("POST", "/records"), ("GET", "/records/{record_id}")]
    findings = [{"type": "endpoint", "value": base_url + path,
                 "source": "fixture", "detail": {"method": method}}
                for method, path in routes]
    try:
        hypotheses = generate_hypotheses(
            findings, target_chains=["multi_session_idor_read"],
            profile=str(profile_file), use_llm=False,
            principal_context={"principal_role": "admin", "principal_id": "existing-admin"},
        )
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert hypothesis.steps[0]["path"] == "/accounts"
        assert hypothesis.steps[1]["path"] == "/sessions"
        assert hypothesis.steps[-1]["path"] == "/records/{{object_id}}"
        assert validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "confirmed"
        assert hypothesis.evidence[-1]["confirmation_ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
