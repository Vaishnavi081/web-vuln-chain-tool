import os
import pytest

from recon import recon_pipeline


class _DummyResponse:
    status_code = 200

    def __init__(self, *args, **kwargs):
        self.headers = {}


@pytest.mark.parametrize("error", [recon_pipeline.requests.exceptions.SSLError,
                                   recon_pipeline.requests.exceptions.ConnectTimeout])
def test_failed_https_stops_before_dispatch(monkeypatch, tmp_path, error):
    seen = []
    def fail(url, **kwargs):
        seen.append((url, kwargs))
        raise error("private diagnostic")

    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, url, **kwargs: fail(url, **kwargs))
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline, "run_nuclei", lambda *a, **kw: pytest.fail("unexpected dispatch"))
    with pytest.raises(RuntimeError, match="HTTPS preflight failed") as exc:
        recon_pipeline.run_recon("https://fixture.invalid", ["nuclei"], ["Cookie: private"])
    assert "private" not in str(exc.value)
    assert len(seen) == 1 and seen[0][0] == "https://fixture.invalid"
    assert seen[0][1]["verify"] is True and seen[0][1]["allow_redirects"] is False


@pytest.mark.parametrize("location", ["http://fixture.invalid/", "//other.invalid/", "/login",
                                      "https://fixture.invalid:444/"])
def test_preflight_redirect(monkeypatch, location):
    response = _DummyResponse()
    response.status_code = 302
    response.headers["Location"] = location
    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, *a, **kw: response)
    url = "https://fixture.invalid"
    if location == "/login":
        assert recon_pipeline.ensure_reachable_url(url) == url
    else:
        with pytest.raises(RuntimeError, match="outside the requested origin"):
            recon_pipeline.ensure_reachable_url(url)


def test_run_recon_uses_run_scoped_outputs_without_removing_old_files(monkeypatch, tmp_path):
    stale_path = tmp_path / "nuclei_raw.jsonl"
    stale_path.write_text('{"old": true}\n')

    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline, "NUCLEI_OUTPUT", str(stale_path))
    monkeypatch.setattr(recon_pipeline, "FFUF_OUTPUT", str(tmp_path / "ffuf_raw.json"))
    monkeypatch.setattr(recon_pipeline, "KATANA_OUTPUT", str(tmp_path / "katana_raw.jsonl"))
    monkeypatch.setattr(recon_pipeline, "ARJUN_OUTPUT", str(tmp_path / "arjun_raw.json"))
    monkeypatch.setattr(recon_pipeline, "ENABLED_SCANNERS", ["nuclei"])
    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, *args, **kwargs: _DummyResponse())

    def fake_nuclei(target_url, output_path, headers=None, **kwargs):
        from pathlib import Path
        output = Path(output_path)
        output.write_text('{"matched-at": "http://example.com/ok"}\n')
        return str(output)

    monkeypatch.setattr(recon_pipeline, "run_nuclei", fake_nuclei)

    result = recon_pipeline.run_recon("http://example.com", enabled_scanners=["nuclei"], headers={})

    assert result["effective_url"] == "http://example.com"
    assert result["nuclei"].startswith(result["run_dir"])
    assert result["scanner_status"]["nuclei"] == "completed"
    assert stale_path.exists()
    assert os.path.isfile(result["nuclei"])


def test_run_recon_concurrent_execution(monkeypatch, tmp_path):
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline.requests.Session, "get", lambda self, *args, **kwargs: _DummyResponse())

    monkeypatch.setattr(recon_pipeline, "run_nuclei", lambda *a, **kw: None)
    monkeypatch.setattr(recon_pipeline, "run_ffuf", lambda *a, **kw: None)
    monkeypatch.setattr(recon_pipeline, "run_katana", lambda *a, **kw: None)
    monkeypatch.setattr(recon_pipeline, "run_arjun", lambda *a, **kw: None)

    res = recon_pipeline.run_recon(
        "http://example.com",
        enabled_scanners=["nuclei", "ffuf", "katana", "arjun"],
    )

    assert res["effective_url"] == "http://example.com"
    assert set(res["scanner_status"].values()) == {"unavailable", "skipped_no_query_params"}


def test_run_recon_keeps_parallel_runs_isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(recon_pipeline, "RAW_DIR", str(tmp_path))
    monkeypatch.setattr(recon_pipeline.requests, "get", lambda *a, **kw: _DummyResponse())
    monkeypatch.setattr(recon_pipeline, "run_nuclei", lambda target, output_path, **kw: output_path)
    first = recon_pipeline.run_recon("http://example.com", ["nuclei"])
    second = recon_pipeline.run_recon("http://example.com", ["nuclei"])
    assert first["run_id"] != second["run_id"]
    assert first["run_dir"] != second["run_dir"]
    assert first["nuclei"] != second["nuclei"]

