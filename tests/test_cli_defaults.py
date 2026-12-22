from types import SimpleNamespace


def test_bare_url_run_detected_only_for_single_positional_url():
    from main import is_bare_url_run

    assert is_bare_url_run(["http://example.test"], SimpleNamespace(target_pos="http://example.test"))
    assert not is_bare_url_run(["http://example.test", "--rag"],
                               SimpleNamespace(target_pos="http://example.test"))
    assert not is_bare_url_run(["--live", "http://example.test"],
                               SimpleNamespace(target_pos=None))


def test_bare_url_discovers_all_installed_supported_scanners(monkeypatch):
    import main

    installed = {"katana", "ffuf", "nuclei"}
    monkeypatch.setattr(main.shutil, "which", lambda name: "/bin/" + name
                        if name in installed else None)
    assert main.available_scanners() == ["katana", "ffuf", "nuclei"]
