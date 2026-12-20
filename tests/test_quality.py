import hashlib
import json
import os

import pytest

from benchmarking.evaluate import compare, evaluate
from benchmarking.quality import calibration, grade
from benchmarking.review import render_review, retention_summary


PASS = {"status_code": 200, "ok": True, "confirmation_ok": True, "body_preview": "PRIVATE",
        "confirmation_assertions": [{"name": "body_contains", "passed": True,
                                      "strength": "strong"}]}
FAMILY = "mass_assignment_to_admin"


@pytest.mark.parametrize("events,expected", [
    ([], "E0"), ([{"confirmation_ok": True}], "E0"), ([PASS], "E1"),
    ([PASS, {"error": "transport"}], "E1"),
    ([dict(PASS, status_code=503)], "E1"), ([dict(PASS, status_code=429)], "E1"),
    ([dict(PASS, confirmation_ok=False, confirmation_assertions=[{
        "name": "body_contains", "passed": False, "strength": "strong"}])], "E0"),
])
def test_levels(events, expected):
    assert grade(events) == expected


@pytest.mark.parametrize("bad", [True, -1, 1.1, "0", float("nan")])
def test_invalid_scores(bad):
    with pytest.raises(ValueError):
        calibration([{"chain_type": FAMILY, "confidence": bad}], {FAMILY: True})


def test_score_coverage():
    records = [{"chain_type": "a", "confidence": value} for value in (.1, .8)]
    records.extend([{"chain_type": "b"}, {"chain_type": "c", "confidence": 1}])
    result = calibration(records, {"a": False, "b": True})
    assert result["missing_scores"] == result["scored_families"] == 1
    assert result["brier_score"] == .64 and result["bins"]["high"]["absent"] == 1
    assert calibration([], {})["brier_score"] is None


def test_comparison_and_review(tmp_path):
    first, second, labels, review = [tmp_path / name for name in ("a", "b", "labels", "review")]
    target = "https://PRIVATE.invalid"
    labels.write_text(json.dumps({"target": target, "labels": {FAMILY: True}}))
    row = {"chain_type": FAMILY, "status": "confirmed",
           "evidence": [dict(PASS), {"status_code": 200, "ok": True,
                                      "independent_observation": True}]}
    data = {"target": target, "scanner_status": {"a": "completed"}, "rag_enabled": True,
            "hypotheses_proposed": [row]}
    first.write_text(json.dumps(data))
    review.write_text(json.dumps({"sha256": hashlib.sha256(first.read_bytes()).hexdigest(),
                                  "grades": {"1": "E4"}}))
    assert evaluate(first, labels, review)["reviewer_attestations"]["E4"] == 1
    row["evidence"] = []
    data["rag_enabled"] = False
    second.write_text(json.dumps(data))
    result = compare(first, second, labels)
    assert "PRIVATE" not in json.dumps(result)
    assert result["second_minus_first"]["recall"] == 0
    assert result["second"]["evidence_filtered_benchmark"]["recall"] == 0
    assert result["second"]["evidence_quality"]["confirmations_needing_review"] == 1
    assert "review=1" in render_review({"metrics": result["second"]})
    with pytest.raises(ValueError, match="digest"):
        evaluate(second, labels, review)
    data["scanner_status"]["a"] = "timeout"
    second.write_text(json.dumps(data))
    result = compare(first, second, labels)
    assert result["second_minus_first"] is result["second"]["calibration"] is None
    data["target"] = "different"
    second.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="target"):
        compare(first, second, labels)


def test_inventory(tmp_path):
    old = tmp_path / "run-PRIVATE"
    old.mkdir()
    os.utime(old, (0, 0))
    (tmp_path / "run-link").symlink_to(old)
    result = retention_summary(tmp_path, 30)
    assert result.endswith("30 days: 1") and "PRIVATE" not in result and old.exists()
