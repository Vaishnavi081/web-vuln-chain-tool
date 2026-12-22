import json
import sys
from pathlib import Path

import pytest

from benchmarking.baseline import count_baseline
from benchmarking.metrics import compute_metrics, load_labels
from reasoning.hypothesis import Hypothesis


def hypothesis(family, status):
    return Hypothesis(chain_type=family, status=status, findings_used=[], reasoning="")


def test_unlabelled_run_reports_outcomes_only():
    metrics = compute_metrics([hypothesis("a", "inconclusive")])
    assert metrics["outcomes"] == {"inconclusive": 1}
    assert metrics["confirmation_rate"] == 0
    assert metrics["benchmark"] is None
    assert compute_metrics([])["confirmation_rate"] is None


def test_scores_labelled_families_once_including_missed_families():
    records = [hypothesis(family, "confirmed") for family in ["a", "a", "b", "extra"]]
    scores = compute_metrics(records, {"a": True, "b": False, "c": True, "d": False})["benchmark"]
    assert scores == {
        "true_positive": 1, "false_positive": 1, "false_negative": 1, "true_negative": 1,
        "unlabelled_confirmed_families": 1, "precision": .5, "recall": .5, "false_positive_rate": .5,
    }
    assert compute_metrics([], {"a": True})["benchmark"]["false_positive_rate"] is None


@pytest.mark.parametrize("target,labels", [("wrong", {"a": True}), ("test", {"a": 1}),
                                            ("test", {"unrecognized": False}), ("test", {})])
def test_invalid_ground_truth(tmp_path, target, labels):
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"target": target, "labels": labels}))
    with pytest.raises(ValueError):
        load_labels(path, "test", ["a"])


def test_baseline_distinguishes_empty_missing_and_invalid(tmp_path):
    path = tmp_path / "baseline.jsonl"
    with pytest.raises(FileNotFoundError):
        count_baseline(path)
    path.write_text("")
    assert count_baseline(path) == 0
    path.write_text('{"template-id":"one"}\n{"template-id":"two"}\n')
    assert count_baseline(path) == 2
    path.write_text('{"template-id":"one"}\nincomplete')
    with pytest.raises(ValueError):
        count_baseline(path)


def test_offline_evaluation_ignores_legacy_metrics(tmp_path):
    from benchmarking.evaluate import evaluate

    target = "http://fixture.invalid"
    family = "mass_assignment_to_admin"
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"target": target, "labels": {family: True}}))
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"target": target, "metrics": {"recall": 0},
                                  "hypotheses_proposed": [{"chain_type": family, "status": "confirmed"}]}))
    assert evaluate(report, str(labels))["benchmark"]["recall"] == 1


def test_suite_pools_labelled_decisions_and_resolves_relative_paths():
    from benchmarking.evaluate import evaluate_suite
    suite = Path(__file__).resolve().parents[1] / "data/benchmark_demo/suite.json"
    result = evaluate_suite(suite)
    assert result["case_count"] == 2
    assert result["cases"]["mixed"]["benchmark"]["precision"] == 0
    assert result["pooled"] == {"true_positive": 1, "false_positive": 1, "false_negative": 1,
                                "true_negative": 1, "unlabelled_confirmed_families": 0,
                                "precision": .5, "recall": .5, "false_positive_rate": .5}


def test_suite_rejects_repeat_reports(tmp_path):
    from benchmarking.evaluate import evaluate_suite
    directory = Path(__file__).resolve().parents[1] / "data/benchmark_demo"
    case = {"id": "one", "report": str(directory / "matched.json"),
            "labels": str(directory / "matched-labels.json")}
    manifest = tmp_path / "suite.json"
    manifest.write_text(json.dumps({"cases": [case, {**case, "id": "two"}]}))
    with pytest.raises(ValueError, match="Repeated"):
        evaluate_suite(manifest)


@pytest.mark.parametrize("baseline_enabled", [True, False])
def test_cli_summary_with_fixture_results(tmp_path, monkeypatch, baseline_enabled, capsys):
    import main

    report = tmp_path / "summary.json"
    target = "http://fixture.invalid/private-marker"
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"target": target, "labels": {main.CHAIN_TYPES[0]: True}}))
    monkeypatch.setattr(sys, "argv", ["tool", target, "-y", "--summary-only", "-o", str(report),
                                      "--scanners", "nuclei", "--benchmark-labels", str(labels)])
    if baseline_enabled:
        sys.argv.append("--baseline")
    monkeypatch.setattr(main, "run_recon", lambda *a, **kw: {"effective_url": target})
    monkeypatch.setattr(main, "normalize", lambda **kw: [{"value": "sensitive-evidence"}])
    monkeypatch.setattr(main, "generate_hypotheses", lambda *a, **kw: [])
    monkeypatch.setattr(main, "validate_all_adaptive", lambda *a, **kw: [])
    baseline = tmp_path / "baseline.jsonl"
    baseline.write_text("")
    monkeypatch.setattr(main, "run_baseline", lambda *args, **kwargs: baseline if baseline_enabled else pytest.fail("unexpected baseline"))
    main.main()
    raw = report.read_text()
    result = json.loads(raw)
    assert "private-marker" not in raw and "sensitive-evidence" not in raw
    text_report = report.with_suffix(".md")
    assert not text_report.exists()
    terminal = capsys.readouterr().out
    assert "SCAN RESULT" in terminal
    assert "Findings recorded: 1" in terminal
    assert "The run checked 0 chain idea(s). None passed every required check." in terminal
    assert "Individually corroborated: 0" in terminal
    assert "unconfirmed leads:" in terminal
    assert result["findings_count"] == 1
    assert result["metrics"]["baseline_findings_count"] == (0 if baseline_enabled else None)
    assert report.stat().st_mode & 0o077 == 0
    assert result["metrics"]["benchmark"]["false_negative"] == 1


def test_failed_report_write_preserves_prior_file(tmp_path):
    import main
    path = tmp_path / "prior.json"
    path.write_text("{}")
    with pytest.raises(TypeError):
        main.write_private_report(path, {"invalid": object()})
    assert path.read_text() == "{}"
    assert list(tmp_path.iterdir()) == [path]


def test_skip_recon_blocks_live_preflight(monkeypatch):
    import main
    monkeypatch.setenv("SKIP_RECON", "true")
    monkeypatch.setattr(sys, "argv", ["tool", "https://fixture.invalid", "-y"])
    monkeypatch.setattr(main, "run_recon", lambda *a, **kw: pytest.fail("unexpected preflight"))
    with pytest.raises(SystemExit) as error:
        main.main()
    assert error.value.code == 2


@pytest.mark.parametrize("code", [429, 503])
def test_monitoring_skips_extra_comparison(monkeypatch, tmp_path, code):
    import main
    from benchmarking.review import render_review
    item = hypothesis(main.CHAIN_TYPES[0], "inconclusive")
    item.evidence = [{"status_code": code, "body_preview": "private"}, {"error": "transport"}]
    output = tmp_path / "summary.json"
    monkeypatch.setattr(sys, "argv", ["tool", "https://fixture.invalid", "-y", "--baseline",
                                      "--scanners", "nuclei", "--summary-only", "-o", str(output)])
    monkeypatch.setattr(main, "run_recon", lambda *a, **kw: {"scanner_status": {"nuclei": "completed"}})
    monkeypatch.setattr(main, "normalize", lambda **kw: [{"value": "fixture"}])
    monkeypatch.setattr(main, "generate_hypotheses", lambda *a, **kw: [item])
    monkeypatch.setattr(main, "validate_all_adaptive", lambda *a, **kw: [])
    monkeypatch.setattr(main, "validate_all", lambda *a, **kw: [])
    monkeypatch.setattr(main, "append_review_ledger", lambda *a, **kw: None)
    monkeypatch.setattr(main, "run_baseline", lambda *a: pytest.fail("unexpected baseline"))
    main.main()
    report = json.loads(output.read_text())
    health = report["metrics"]["validation_health"]
    assert health["recorded_responses"] == health["transport_errors"] == 1
    assert health[f"http_{code}"] == 1
    assert health["http_5xx"] == int(code == 503)
    assert "Baseline skipped" in render_review(report)
    assert "private" not in output.read_text()


def test_incomplete_suite_has_no_pooled_scores(tmp_path):
    from benchmarking.evaluate import evaluate_suite
    directory = Path(__file__).resolve().parents[1] / "data/benchmark_demo"
    report = json.loads((directory / "matched.json").read_text())
    report["scanner_status"] = {"one": "empty", "two": "timed_out", "three": "disabled"}
    (tmp_path / "report.json").write_text(json.dumps(report))
    manifest = tmp_path / "suite.json"
    manifest.write_text(json.dumps({"cases": [{"id": "partial", "report": "report.json",
                                              "labels": str(directory / "matched-labels.json")}]}))
    result = evaluate_suite(manifest)
    assert result["cases"]["partial"]["scanner_completion"] == "partial"
    assert result["pooled"] is None and result["excluded_cases"] == ["partial"]
