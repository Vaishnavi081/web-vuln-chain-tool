import os

from config.scope import ScopeContract
from recon import nuclei_runner


def test_nuclei_options_allow_zero_retries(monkeypatch):
    monkeypatch.setenv(
        "NUCLEI_FLAGS",
        "-no-interactsh -severity critical,high -rate-limit 20 -timeout 5 -retries 0",
    )
    options = nuclei_runner._nuclei_options()
    assert options["severity"] == "critical,high"
    assert options["rate_limit"] == "20"
    assert options["timeout"] == "5"
    assert options["retries"] == "0"


def test_scoped_nuclei_command_uses_one_bounded_tag_filter(monkeypatch, tmp_path):
    captured = {}
    scope = ScopeContract.for_target("https://example.test/")

    monkeypatch.setattr(nuclei_runner.shutil, "which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr(ScopeContract, "scanner_args", lambda self, scanner, target: [
        "-rate-limit", "5", "-severity", "critical,high", "-tags", "idor",
    ])

    def fake_run(self, command, *, scanner, target, timeout):
        captured.update(command=command, timeout=timeout)

    monkeypatch.setattr(ScopeContract, "run_scanner_process", fake_run)
    nuclei_runner.run_nuclei(
        "https://example.test/", str(tmp_path / "nuclei.jsonl"), scope=scope,
    )
    command = captured["command"]
    assert command.count("-tags") == 1
    assert command[command.index("-severity") + 1] == "critical,high"
    assert command[command.index("-retries") + 1] == "0"
    assert captured["timeout"] == 120


def test_nuclei_uses_scoped_target_list_and_removes_temporary_file(monkeypatch, tmp_path):
    captured = {}
    scope = ScopeContract.for_target("https://example.test/")
    monkeypatch.setattr(nuclei_runner.shutil, "which", lambda name: "/usr/bin/nuclei")
    monkeypatch.setattr(ScopeContract, "scanner_args", lambda self, scanner, target: [
        "-rate-limit", "5", "-severity", "critical,high", "-tags", "idor",
    ])

    def fake_run(self, command, *, scanner, target, timeout):
        target_file = command[command.index("-list") + 1]
        captured["command"] = command
        captured["target_file"] = target_file
        captured["targets"] = open(target_file, encoding="utf-8").read().splitlines()

    monkeypatch.setattr(ScopeContract, "run_scanner_process", fake_run)
    nuclei_runner.run_nuclei(
        "https://example.test/", str(tmp_path / "nuclei.jsonl"),
        target_urls=["https://example.test/a", "https://example.test/b",
                     "https://example.test/a"],
        scope=scope,
    )

    assert captured["targets"] == ["https://example.test/a", "https://example.test/b"]
    assert captured["command"].count("-list") == 1
    assert not os.path.exists(captured["target_file"])
