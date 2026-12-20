import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest

from web_chain_cli import evidence_fusion as fusion
from web_chain_cli.live_evidence import Session, origin, write_report
from web_chain_cli.receiver_evidence import compare_receipts
from reasoning import llm_client


@pytest.mark.parametrize("status,mime,expected", [
    (404, "application/json", False), (200, "application/json", False),
    (404, "text/html", False), (None, None, False), (200, "text/html", True),
])
def test_document_context(status, mime, expected):
    url = "https://app.invalid/"
    session = Session(url)
    session.record_referrer(url, False, "https://api.invalid/spec", "GET", 200,
                            "contains initiating origin", document_status=200)
    finding = dict(type="access_control", value=url, source="header_scan",
                   rule="http-missing-security-headers", matcher="referrer-policy",
                   response_context=dict(status=status, media_type=mime, matcher_status=True))
    result, = fusion.correlate(session, [finding], local_review=True)
    assert result["header_checks"]["S1"]["eligible"] is expected
    assert (result["status"] == "pending_review") is expected


def test_partial_receiver_file(tmp_path):
    path = tmp_path / "access"
    record = dict(request_id="one", url="http://receiver/", method="GET", referer=None)
    obs = dict(record, phase="baseline", evidence=["E1"])
    line = json.dumps(record) + "\n"
    for count, expected in [(1, "provisional_exact_match"), (2, "unverified")]:
        path.write_text(line * count + "{")
        result = compare_receipts(path, [obs])
        assert result["status"] == "partial"
        assert result["requests"][0]["comparison"] == expected


def test_unicode_and_port():
    session = Session("http://app.invalid")
    assert session.route_id("http://app.invalid/café") == session.route_id("http://app.invalid/caf%C3%A9")
    with pytest.raises(ValueError, match="zero"):
        origin("http://app.invalid:0/")
    assert origin("https://app.invalid") == origin("https://app.invalid:443")
    assert origin("https://app.invalid:8443")[2] == 8443
    with patch.object(fusion.http.client, "HTTPConnection") as connection:
        fusion.scan_headers("http://app.invalid/café/%2F?q=olé&keep=%2B")
        connection.return_value.request.assert_called_once_with(
            "GET", "/caf%C3%A9/%2F?q=ol%C3%A9&keep=%2B", headers={"Connection": "close"})


@pytest.mark.parametrize("retries", [0, 2])
def test_groq_exhaustion(monkeypatch, retries):
    monkeypatch.setattr(llm_client, "GROQ_API_KEY", "dummy")
    with patch.object(llm_client.requests, "post", return_value=MagicMock(status_code=429)) as post, \
            patch.object(llm_client.time, "sleep") as sleep:
        with pytest.raises(RuntimeError, match="HTTP 429"):
            llm_client._call_groq("test", 8, "test", retries, model="fixture")
    assert post.call_count == retries + 1
    assert sleep.call_count == retries


def test_report_publication(tmp_path):
    path = tmp_path / "report.json"
    with pytest.raises(TypeError):
        write_report(path, {"fails": object()})
    assert list(tmp_path.iterdir()) == []

    def publish(i):
        try:
            write_report(path, {"winner": i})
            return i
        except FileExistsError:
            return None

    with ThreadPoolExecutor(2) as pool:
        winners = [i for i in pool.map(publish, [1, 2]) if i is not None]
    assert winners == [json.loads(path.read_text())["winner"]]
    assert list(tmp_path.iterdir()) == [path]
    assert path.stat().st_mode & 0o077 == 0
