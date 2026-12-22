from threading import Thread

from fixtures.positive_chain.server import PositiveMassAssignmentServer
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
            "detail": "status=401", "response_context": {"status": 401,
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

        adaptive_result = run_adaptive(
            hypothesis, base_url, profile="test-fixture",
            continuation_policy="deterministic",
        )
        assert adaptive_result.success
        assert hypothesis.status == "confirmed"
        assert hypothesis.validation_reason == "Explicit final-effect assertions passed"
        assert evidence_assessment(hypothesis.evidence, status=hypothesis.status)["grade"] == "E2"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


def test_registration_effect_is_reported_as_e1_without_claiming_a_chain():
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
        assert len(hypotheses) == 1
        hypothesis = hypotheses[0]
        assert len(hypothesis.steps) == 1
        assert not validate_hypothesis(hypothesis, base_url)
        assert hypothesis.status == "observed"
        assert evidence_assessment(hypothesis.evidence, status=hypothesis.status)["grade"] == "E1"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
