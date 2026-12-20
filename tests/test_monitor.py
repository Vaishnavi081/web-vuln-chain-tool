import json
from unittest.mock import MagicMock
import ssl

import pytest

from benchmarking import monitor


@pytest.mark.parametrize("status,outcome", [(200,"ok"), (302,"redirect"), (429,"rate_limited"), (503,"server_error")])
def test_sample(monkeypatch, tmp_path, capsys, status, outcome):
    client = MagicMock()
    monkeypatch.setattr(monitor.http.client, "HTTPSConnection", client)
    conn = client.return_value
    conn.sock.getpeercert.return_value = {"notAfter": "Jan  1 00:00:00 2040 GMT"}
    response = conn.getresponse.return_value.__enter__.return_value
    response.status = status
    response.getheader.return_value = "PRIVATE"
    output = tmp_path / "sample.json"
    url = "https://example.invalid/PRIVATE"
    assert monitor.main(["--online", url, "-o", str(output)]) == int(status != 200)
    conn.request.assert_called_once_with("GET", "/PRIVATE", headers={"Connection": "close"})
    conn.close.assert_called_once()
    data = json.loads(output.read_text())
    assert data["outcome"] == outcome and data["tls_days_left"] > 0
    assert "PRIVATE" not in output.read_text() + capsys.readouterr().out
    assert output.stat().st_mode & 0o077 == 0
    assert monitor.compare(data, data)["changed_headers"] == []
    with pytest.raises(ValueError):
        monitor.compare(dict(data, endpoint_id="other"), data)


@pytest.mark.parametrize("url", ["ftp://example.invalid", "https://user@host", "http://host/?key=1",
                                 "https://host/#fragment", "http://host:90000"])
def test_invalid(url):
    with pytest.raises(ValueError):
        monitor.sample(url)


def test_tls_failure(monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(monitor.http.client, "HTTPSConnection", client)
    client.return_value.connect.side_effect = ssl.SSLCertVerificationError()
    assert monitor.sample("https://example.invalid")["outcome"] == "certificate_error"
    client.return_value.request.assert_not_called()


def test_offline_benchmark(tmp_path, capsys, monkeypatch):
    from config.settings import CHAIN_TYPES

    monkeypatch.setattr(monitor, "sample", lambda url: pytest.fail("unexpected health request"))
    report = tmp_path / "report.json"
    labels = tmp_path / "labels.json"
    report.write_text(json.dumps({"target": "test", "hypotheses_proposed": [],
                                  "reasoning_mode": "fallback", "rag_enabled": False}))
    labels.write_text(json.dumps({"target": "test", "labels": {next(iter(CHAIN_TYPES)): False}}))
    assert monitor.main(["--benchmark", str(report), str(labels)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["configuration"] == {"reasoning_mode": "fallback", "rag_enabled": False}
    assert result["benchmark"]["true_negative"] == 1
    with pytest.raises(SystemExit) as error:
        monitor.main(["--benchmark", str(report)])
    assert error.value.code == 2
