import hashlib
import json

from benchmarking.chain_ranking_eval import evaluate


def _write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    return path.read_bytes()


def test_ranking_evaluation_reports_precision_by_generic_metadata_fields(tmp_path):
    ranking = {
        "chains": [
            {"path": ["a", "b"], "ranking_score": 0.9,
             "review_tier": "A", "partial": False},
            {"path": ["a", "c"], "ranking_score": 0.8,
             "review_tier": "B", "partial": True},
            {"path": ["b", "c"], "ranking_score": 0.7,
             "review_tier": "B", "partial": False},
        ]
    }
    ranking_path = tmp_path / "ranking.json"
    ranking_bytes = _write_json(ranking_path, ranking)
    labels = {
        "schema_version": 1,
        "dataset_id": "fixture-independent-ranking",
        "ranking_sha256": hashlib.sha256(ranking_bytes).hexdigest(),
        "judgments": [
            {"path": ["a", "b"], "relevant": True, "source": "blind-review"},
            {"path": ["a", "c"], "relevant": False, "source": "blind-review"},
        ],
    }
    labels_path = tmp_path / "labels.json"
    _write_json(labels_path, labels)

    result = evaluate(
        ranking_path, labels_path, cutoffs=(1, 2),
        stratify_by=("review_tier", "partial"),
    )

    by_tier = {item["value"]["value"]: item for item in
               result["stratified_precision_at_k"]["review_tier"]}
    assert by_tier["A"]["metrics_at_k"]["1"]["precision"] == 1.0
    assert by_tier["B"]["metrics_at_k"]["1"]["precision"] == 0.0
    assert by_tier["B"]["metrics_at_k"]["2"]["precision"] is None

    by_partial = {item["value"]["value"]: item for item in
                  result["stratified_precision_at_k"]["partial"]}
    assert by_partial[True]["metrics_at_k"]["1"]["precision"] == 0.0
    assert by_partial[False]["metrics_at_k"]["2"]["judged_count"] == 1
    assert by_partial[False]["metrics_at_k"]["2"]["precision"] is None


def test_ranking_evaluation_rejects_duplicate_strata_fields(tmp_path):
    ranking_path = tmp_path / "ranking.json"
    _write_json(ranking_path, {"chains": []})
    labels_path = tmp_path / "labels.json"
    _write_json(labels_path, {"schema_version": 1})

    try:
        evaluate(ranking_path, labels_path, stratify_by=("tier", "tier"))
    except ValueError as exc:
        assert "stratify_by" in str(exc)
    else:
        raise AssertionError("duplicate strata fields should be rejected")
