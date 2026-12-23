from pathlib import Path

from benchmarking.ai_failure_diagnosis import diagnose
from benchmarking.ai_gate_offline_eval import evaluate_offline


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/ai_discovery_v1"


def test_fixed_proposals_exercise_gate_without_provider_calls():
    report = evaluate_offline()
    decisions = {item["case_id"]: item["decisions"][0]
                 for item in report["cases"]}
    assert report["status_counts"] == {"completed": 8}
    assert decisions["causal_unique"]["evidence_level"] == "causal_dependency"
    assert decisions["causal_resolved"]["state"] == "supported"
    assert decisions["causal_competing"]["state"] == "unresolved"
    assert decisions["causal_overlap"]["state"] == "unresolved"
    assert decisions["causal_cross_principal"]["state"] == "supported"
    assert decisions["causal_unrelated"]["state"] == "unresolved"
    assert decisions["causal_no_timing"]["state"] == "unresolved"


def test_saved_reports_separate_model_schema_errors_from_rate_limits():
    report = diagnose(DATA / "causal_gate_holdout_gemini_report.json",
                      DATA / "causal_gate_holdout_groq_report.json")
    gemini, groq = report["reports"]
    assert gemini["category_counts"] == {
        "malformed_evidence_reference_id": 6, "valid_response": 2,
    }
    assert groq["category_counts"] == {
        "malformed_evidence_reference_id": 4, "provider_rate_limit_429": 4,
    }
    assert all(case["output_truncation_status"] == "not_recorded"
               for provider in report["reports"] for case in provider["cases"])
