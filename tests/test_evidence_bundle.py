import json

import pytest

from web_chain_cli import evidence_bundle, monitor


def test_bundle_sources_and_privacy(tmp_path):
    scanner = tmp_path / "scanner.json"
    browser = tmp_path / "browser.json"
    scanner.write_text(json.dumps(dict(target="https://example.test", findings=[
        dict(type="endpoint", source=source, value="PRIVATE", matcher=source,
             response_context=dict(status=200, payload="PRIVATE"))
        for source in ("arjun", "katana", "ffuf", "nuclei")])))
    browser.write_text(json.dumps(dict(origin=["https","example.test",443],
        observations=[dict(id="E1", kind="clicked_dom_text", text="PRIVATE")],
        reviews=[dict(verdict="unresolved", reason="PRIVATE")],
        pages=[dict(id="P1", attributes=[dict(value="PRIVATE")])])))
    output = tmp_path / "result.json"
    assert monitor.main(["bundle", str(scanner), str(browser), str(scanner), "-o", str(output)]) == 0
    result = json.loads(output.read_text())
    assert result["counts"] == dict(scanner=4, browser=1, human_review=1, page=1)
    assert len(set(r["id"] for r in result["records"])) == 7
    assert "PRIVATE" not in output.read_text()
    assert output.stat().st_mode & 0o077 == 0


def test_mismatch_and_invalid_report(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text('{"target":"https://example.test","findings":[]}')
    with pytest.raises(ValueError, match="origins differ"):
        evidence_bundle.bundle([path], ("https","example.test",444))
    path.write_text('{"target":"https://example.test","findings":[false]}')
    with pytest.raises(ValueError, match="/findings/0"):
        evidence_bundle.bundle([path])


def test_scan_inventory(tmp_path, monkeypatch):
    from web_chain_cli import evidence_fusion, live_evidence
    saved = tmp_path / "saved.json"
    saved.write_text('{"target":"https://app.test","findings":[{"source":"nuclei","type":"endpoint"}]}')
    output = tmp_path / "result.json"
    monkeypatch.setattr(evidence_fusion, "scan_headers", lambda url: (dict(outcome="completed", status=200), []))
    def capture(session, url, seconds):
        session.observe("clicked_dom_text", url)
    monkeypatch.setattr(live_evidence, "capture", capture)
    assert monitor.main(["scan","https://app.test","--include-report",str(saved),"-o",str(output)]) == 0
    inventory = json.loads(output.read_text())["evidence_bundle"]
    assert inventory["counts"] == {"scanner": 1, "browser": 1}
    assert inventory["records"][-1]["source"] == "current"


def test_raw_exports_and_browser(tmp_path):
    browser = tmp_path / "browser.json"
    browser.write_text(json.dumps(dict(origin=["https", "example.test", 443],
                                       observations=[dict(id="E1", kind="visible_text")])))
    url = "https://example.test/docs?key=PRIVATE"
    nuclei = tmp_path / "nuclei.jsonl"
    nuclei.write_text("".join(json.dumps({"matched-at": url, "template-id": "headers",
                                          "matcher-name": matcher, "status-code": 200}) + "\n"
                              for matcher in ["first", "second"]))
    ffuf = tmp_path / "ffuf.json"
    ffuf.write_text(json.dumps({"results": [{"url": url, "status": 200}]}))
    katana = tmp_path / "katana.jsonl"
    katana.write_text(json.dumps({"request": {"endpoint": url}}) + "\n{}\n")
    arjun = tmp_path / "arjun.json"
    arjun.write_text(json.dumps({url: {"params": ["foo", "bar"]}}))
    output = tmp_path / "bundle.json"
    monitor.main(["bundle", str(browser), "--nuclei-report", str(nuclei),
                  "--ffuf-report", str(ffuf), "--katana-report", str(katana),
                  "--arjun-report", str(arjun), "--arjun-report", str(arjun), "-o", str(output)])
    result = json.loads(output.read_text())
    assert result["counts"] == {"scanner": 6, "browser": 1}
    assert len(result["sources"]) == 5
    assert [row["metadata"]["matcher"] for row in result["records"][1:3]] == ["first", "second"]
    assert result["records"][1]["raw_location"] == "line 1"
    assert sum(src.get("skipped", 0) for src in result["sources"].values()) == 1
    assert "PRIVATE" not in output.read_text()


@pytest.mark.parametrize("text", ['{"url":"https://other.test/"}', '{'])
def test_bad_raw_input_stops_before_capture(tmp_path, text):
    raw = tmp_path / "katana.jsonl"
    raw.write_text(text)
    output = tmp_path / "result.json"
    with pytest.raises(SystemExit) as error:
        monitor.main(["scan", "https://example.test", "--katana-report", str(raw), "-o", str(output)])
    assert error.value.code == 2
    assert not output.exists()
