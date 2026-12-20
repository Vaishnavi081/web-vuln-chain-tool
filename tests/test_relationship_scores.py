import pytest

from research.evaluation.relationship_scores import compare, score


def test_discriminating_model_beats_always_positive_and_keeps_missing_variants():
    rows = [dict(incident_id="a", pair_id="pair-a", variant=v, expected=c, predicted=c) for v, c in (
        ("explicit_dependency", "preconditions"), ("cooccurrence_only", "co_occurs"),
        ("insufficient_bridge", "unknown"), ("scoped_unrelated_control", "unknown"))]
    rows.append(dict(incident_id="b", variant="explicit_dependency",
                     expected="enables", predicted="amplifies"))
    result = compare(rows)
    assert result["model"]["over_claims"] == 0
    assert result["always_enables"]["over_claims"] == 3
    assert result["model"]["dependency_class_accuracy"]["value"] == 0.5
    assert result["model"]["complete_incident_accuracy"]["denominator"] == 1
    assert result["model"]["per_incident_correctness"]["b"]["cooccurrence_only"] is None
    assert result["always_enables"]["insufficient_bridge_abstention"]["value"] == 0
    assert result["model"]["specificity_constrained"]["precision"]["value"] == 1
    baseline = result["always_enables"]["specificity_constrained"]
    assert baseline["precision"]["denominator"] == 0
    assert baseline["precision"]["value"] is None
    assert baseline["success_rate_on_positive_incidents"]["value"] == 0


def test_duplicate_variants_rejected_and_empty_metrics_undefined():
    row = dict(incident_id="a", variant="explicit_dependency", expected="enables", predicted="enables")
    with pytest.raises(ValueError):
        score([row, row])
    assert score([])["dependency_class_accuracy"]["value"] is None


@pytest.mark.parametrize("pair_ids", [
    [None, None, None, None],
    ["a", "a", "b", "a"],
])
def test_specificity_requires_recorded_same_pair(pair_ids):
    variants = ("explicit_dependency", "cooccurrence_only",
                "insufficient_bridge", "scoped_unrelated_control")
    labels = ("enables", "co_occurs", "unknown", "unknown")
    rows = [dict(incident_id="a", pair_id=p, variant=v, expected=c, predicted=c)
            for p, v, c in zip(pair_ids, variants, labels)]
    result = score(rows)
    assert result["complete_incident_accuracy"]["value"] == 1
    assert result["specificity_constrained"]["complete_incident_n"] == 0
    assert result["specificity_constrained"]["precision"]["value"] is None
