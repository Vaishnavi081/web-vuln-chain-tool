import json
import subprocess
import sys

import pytest

from benchmarking.review import main, render_har, render_review, render_zap


def test_archive_summary_omits_private_fields():
    entries = [{"request": {"url": "PRIVATE", "postData": {"mimeType": mime, "text": "PRIVATE"}},
                "response": {"status": 200}} for mime in
               ("application/json", "multipart/form-data; boundary=PRIVATE", "application/x-www-form-urlencoded")]
    output = render_har({"log": {"entries": entries}})
    assert "PRIVATE" not in output and "2xx: 3" in output
    assert all(f"{kind}: 1" in output for kind in ("JSON", "Multipart", "Form"))
    with pytest.raises(ValueError):
        render_har({"log": {"entries": [None]}})


def test_append_notes_preserves_previous_observations(tmp_path, monkeypatch):
    path = tmp_path / "notes.md"
    path.write_text("First entry")
    answers = iter(["Opened page", "Saw welcome message", ""])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    main(["--notes", str(path), "--add-note"])
    assert path.read_text().startswith("First entry\n## ")
    assert "Evidence: [missing]" in path.read_text()


@pytest.mark.parametrize("extra,expected", [
    (["data/benchmark_demo/mixed.json", "--explain"], 0),
    (["--notes", "notes.txt"], 0),
    (["https://challenge.invalid"], 2),
    (["--scanners", "nuclei"], 2),
    ([], 2),
])
def test_offline_cli_never_connects_or_launches_tools(tmp_path, extra, expected):
    notes = tmp_path / "notes.txt"
    notes.write_text("Checked the welcome page manually.")
    args = [str(notes) if arg == "notes.txt" else arg for arg in extra]
    guard = """
import runpy, sys
def deny(event, args):
    if event.startswith(('socket.', 'subprocess.', 'os.exec', 'os.spawn', 'os.posix_spawn', 'os.system')):
        raise AssertionError('offline mode attempted ' + event)
sys.addaudithook(deny)
runpy.run_module('main', run_name='__main__')
"""
    result = subprocess.run([sys.executable, "-c", guard, "--offline", *args],
                            capture_output=True, text=True)
    assert result.returncode == expected, result.stderr
    if "--notes" in args:
        assert "Checked the welcome page manually." in result.stdout


def test_review_cli_uses_saved_evidence_only(tmp_path):
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({"hypotheses_proposed": [{
        "status": "confirmed", "chain_type": "mass_assignment_to_admin",
        "evidence": [{"status_code": 200, "confirmation_ok": True},
                     {"status_code": 403, "confirmation_ok": False, "body_preview": "PRIVATE"},
                     {"error": "transport"}],
    }]}))
    cli = subprocess.run([sys.executable, "-m", "benchmarking.review", str(path)],
                         capture_output=True, text=True, check=True)
    assert "2 | failed [review] | transport" in cli.stdout
    assert "PRIVATE" not in cli.stdout


def test_summary_and_empty_report():
    assert "observed: 2" in render_review({"metrics": {"outcomes": {"observed": 2}}})
    assert "coverage is unknown" in render_review({"hypotheses_proposed": []})
    with pytest.raises(ValueError):
        render_review({"hypotheses_proposed": [{"evidence": None}]})


def test_explanation_points_to_last_assertion_and_omits_raw_response():
    report = {"hypotheses_proposed": [{"status": "confirmed", "evidence": [
        {"confirmation_ok": True}, {"confirmation_ok": False, "body_preview": "PRIVATE"},
        {"error": "dependency"}]}]}
    text = render_review(report, explain=True)
    assert "hypotheses_proposed[0].evidence[1].confirmation_ok" in text
    assert "did not match" in text and "missing an input" in text and "PRIVATE" not in text


@pytest.mark.parametrize("with_project", [False, True])
def test_zap_cli(tmp_path, with_project):
    zap = tmp_path / "zap.json"
    zap.write_text(json.dumps({"site": [{"alerts": [{
        "name": "Cookie flag", "riskcode": "1", "confidence": 2, "count": "8",
        "instances": [{"uri": "PRIVATE", "evidence": "PRIVATE"}],
    }]}, {"alerts": []}]}), encoding="utf-8-sig")
    project = tmp_path / "project.json"
    project.write_text('{"hypotheses_proposed":[]}')
    args = [sys.executable, "-m", "benchmarking.review"]
    if with_project:
        args.append(str(project))
    cli = subprocess.run(args + ["--zap", str(zap)], capture_output=True, text=True, check=True)
    assert ("No hypotheses recorded" in cli.stdout) == with_project
    assert "Cookie flag | Low | Medium | 8" in cli.stdout
    assert "Site 2 (0 alert groups)" in cli.stdout
    assert "PRIVATE" not in cli.stdout


def test_zap_missing_counts_and_unknown_ratings():
    alerts = [{"alert": "First", "instances": []}, {"alert": "Second"}]
    output = render_zap({"site": [{"alerts": alerts}]})
    assert "First | unknown | unknown | 0" in output
    assert "Second | unknown | unknown | unknown" in output
    with pytest.raises(ValueError, match="Missing alert list"):
        render_zap({"site": [{}]})
