from reasoning.hypothesis import Hypothesis
from validation.evidence import assertion_strength, evidence_assessment
from validation.validator import _assertion_records


class Response:
    status_code = 200
    text = "stored CANARY_123456"
    headers = {"Content-Type": "text/plain"}

    def json(self):
        return {"ok": True}


def test_assertion_strength_prioritizes_specificity():
    assert assertion_strength("status_in", [200]) == "weak"
    assert assertion_strength("body_contains", "success") == "medium"
    assert assertion_strength("body_contains", "flag") == "medium"
    assert assertion_strength("body_contains", "please flag this") == "strong"  # long marker-like value
    assert assertion_strength("body_contains", "CANARY_123456") == "strong"
    assert assertion_strength("body_regex", r"flag\\{[a-z0-9]+\\}") == "strong"
    assert assertion_strength("body_differs_from_unauthenticated", True) == "strong"
    assert assertion_strength("json_array_contains", {
        "path": "data", "match": {"author": "jim", "message": "unique"},
    }) == "strong"
    assert assertion_strength("json_array_contains", {"path": "data", "match": {}}) == "medium"


def test_validator_records_strength_without_body_or_url():
    records = _assertion_records(Response(), {"expect": {
        "status_in": [200], "body_contains": "CANARY_123456",
    }})
    assert records == [
        {"name": "status_in", "passed": True, "strength": "weak"},
        {"name": "body_contains", "passed": True, "strength": "strong"},
    ]
    assert all("url" not in item and "body" not in item for item in records)


def test_single_strong_assertion_is_e1_and_needs_corroboration():
    assessment = evidence_assessment([{
        "ok": True,
        "assertions": [{"name": "body_contains", "passed": True, "strength": "strong"}],
    }])
    assert assessment["grade"] == "E1"
    assert assessment["verification_state"] == "observed"
    assert "an independent corroborating observation" in assessment["review_requirements"]


def test_e2_requires_explicit_independent_observation():
    final_effect = {"ok": True, "status_code": 200, "confirmation_ok": True,
                    "confirmation_assertions": [{"name": "body_contains", "passed": True,
                                                 "strength": "strong"}]}
    second_observation = {"ok": True, "status_code": 200, "independent_observation": True}
    assessment = evidence_assessment([final_effect, second_observation])
    assert assessment["grade"] == "E2"
    assert assessment["verification_state"] == "verified"
    assert assessment["review_requirements"] == []


def test_nested_tenant_seven_observations_remain_e1_without_baseline_marker():
    """Reproduce Phase 12 E1 from sanitized event shape, with no grade changes."""
    events = [
        {"ok": True, "status_code": 201,
         "assertions": [{"name": "status_in", "passed": True, "strength": "weak"}]},
        {"ok": True, "status_code": 200,
         "assertions": [{"name": "status", "passed": True, "strength": "weak"}]},
        {"ok": True, "status_code": 201,
         "assertions": [{"name": "json_equals", "passed": True, "strength": "strong"}]},
        {"ok": True, "status_code": 200,
         "assertions": [{"name": "json_equals", "passed": True, "strength": "strong"}]},
        {"ok": True, "status_code": 201,
         "assertions": [{"name": "status_in", "passed": True, "strength": "weak"}]},
        {"ok": True, "status_code": 200,
         "assertions": [{"name": "status", "passed": True, "strength": "weak"}]},
        {"ok": True, "status_code": 200, "confirmation_ok": True,
         "assertions": [{"name": "status", "passed": True, "strength": "weak"}],
         "confirmation_assertions": [
             {"name": "json_equals", "passed": True, "strength": "strong"},
             {"name": "json_not_equals", "passed": True, "strength": "strong"},
         ]},
    ]
    assessment = evidence_assessment(events, status="confirmed")
    assert len(events) == 7
    assert assessment["grade"] == "E1"
    assert assessment["strong_assertions"] == 4
    assert assessment["corroborated"] is False
    assert "an independent corroborating observation" in assessment["review_requirements"]


def test_unauthenticated_401_same_resource_baseline_is_eligible_corroboration():
    final_effect = {"ok": True, "status_code": 200, "confirmation_ok": True,
                    "confirmation_assertions": [{"name": "json_not_equals", "passed": True,
                                                 "strength": "strong"}]}
    unauthenticated = {"ok": True, "status_code": 401, "baseline": True,
                       "independent_observation": True}
    assessment = evidence_assessment([final_effect, unauthenticated])
    assert assessment["grade"] == "E2"
    assert assessment["corroborated"] is True


def test_hypothesis_report_exposes_review_fields():
    hypothesis = Hypothesis("example", [], "", status="confirmed", evidence=[{
        "ok": True, "assertions": [{"name": "status_in", "passed": True, "strength": "weak"}],
    }])
    report = hypothesis.to_dict()
    assert report["evidence_grade"] == "E0"
    assert report["verification_state"] == "unsubstantiated"
    assert "evidence_review_requirements" in report


def test_transport_only_inconclusive_run_is_not_assessable():
    hypothesis = Hypothesis("example", [], "", status="inconclusive", evidence=[{
        "ok": False, "error": "transport", "reason": "connection refused",
    }])
    report = hypothesis.to_dict()
    assert report["evidence_grade"] == "NA"
    assert report["verification_state"] == "not_assessable"
    assert "live target response" in report["evidence_review_requirements"][0]


def test_inconclusive_run_with_response_keeps_grade_and_marks_network_interruption():
    hypothesis = Hypothesis("example", [], "", status="inconclusive", evidence=[
        {"ok": True, "status_code": 200,
         "assertions": [{"name": "body_contains", "passed": True, "strength": "strong"}]},
        {"ok": False, "error": "transport", "reason": "connection refused"},
    ])
    report = hypothesis.to_dict()
    assert report["evidence_grade"] == "E1"
    assert report["verification_state"] == "inconclusive_network"
