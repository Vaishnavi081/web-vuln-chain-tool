import os

from config.scope import ScopeContract
from recon import arjun_runner


def test_arjun_uses_scoped_target_list_and_removes_temporary_file(monkeypatch, tmp_path):
    captured = {}
    scope = ScopeContract.for_target("https://example.test/")
    monkeypatch.setattr(arjun_runner, "_find_arjun_binary", lambda: "/usr/bin/arjun")
    monkeypatch.setattr(ScopeContract, "scanner_args", lambda self, scanner, target: [
        "--rate-limit", "5", "--disable-redirects",
    ])

    def fake_run(self, command, *, scanner, target, timeout):
        target_file = command[command.index("-i") + 1]
        captured["command"] = command
        captured["target_file"] = target_file
        with open(target_file, encoding="utf-8") as handle:
            captured["targets"] = handle.read().splitlines()

    monkeypatch.setattr(ScopeContract, "run_scanner_process", fake_run)
    result = arjun_runner.run_arjun(
        "https://example.test/", str(tmp_path / "arjun.json"),
        target_urls=["https://example.test/a", "https://example.test/b",
                     "https://example.test/a"],
        scope=scope,
    )

    assert result == str(tmp_path / "arjun.json")
    assert captured["targets"] == ["https://example.test/a", "https://example.test/b"]
    assert captured["command"].count("-i") == 1
    assert not os.path.exists(captured["target_file"])
