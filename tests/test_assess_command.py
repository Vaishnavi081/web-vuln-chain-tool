import json
from collections import Counter
import pytest
from web_chain_cli import assess, monitor
from reasoning import llm_client


@pytest.mark.parametrize("action", ["accept", "correct", "reject", "defer", "interrupt", "429"])
def test_command(tmp_path, monkeypatch, action):
    url = "https://private.example/secret?id=private"
    out = tmp_path / "report.json"
    answers = iter([url] + ([] if action=="interrupt" else [action,"replacement","reason"]))
    def answer(_):
        x = next(answers, None)
        if x is None:
            raise EOFError
        return x
    monkeypatch.setattr("builtins.input", answer)
    def capture(target, seconds):
        assert target == url and seconds == 90
        return Counter(other_origin_image_request=2, same_origin_document_request=1)
    monkeypatch.setattr(assess, "capture_categories", capture)
    def fake(payload, tokens, instructions, retries, **kw):
        assert "private" not in payload and "secret" not in payload
        assert "other origin image request" in payload
        if action == "429":
            raise RuntimeError("HTTP 429")
        return json.dumps(dict(findings=[dict(id="F1",citations=["E1"],
            claim="Other origin image", limits="Purpose unknown")], hypotheses=[]))
    monkeypatch.setattr(llm_client, "_call_groq", fake)
    assert monitor.main(["assess","-o",str(out)]) == int(action in ("429","interrupt"))
    report = json.loads(out.read_text())
    assert "private.example" not in out.read_text()
    assert not report["validation_run"] and out.stat().st_mode & 0o077 == 0
    assert "RRF" in report["method"]
    if action == "429":
        assert report["generation"]["status"] == "rate_limited"
    else:
        assert report["review_counts"] == {("pending" if action=="interrupt" else action):1}
        if action == "correct":
            assert report["review_rounds"][0]["decisions"][0]["correction"] == "replacement"


def test_local_and_empty(monkeypatch,tmp_path):
    monkeypatch.setattr(llm_client, "_call_groq", lambda *a, **kw: pytest.fail("network call"))
    for i, counts in enumerate([Counter(),Counter(same_origin_document_request=1)]):
        monkeypatch.setattr(assess,"capture_categories",lambda *a: counts)
        out = tmp_path / str(i)
        assert monitor.main(["assess","https://example.test","--local-only","-o",str(out)]) == 1-i
        assert json.loads(out.read_text())["generation"]["status"] == ["no_observations","local_only"][i]


def test_close_early(monkeypatch):
    import playwright.sync_api as api
    from unittest.mock import MagicMock
    pw = MagicMock()
    browser = pw.return_value.__enter__.return_value.chromium.launch.return_value
    page = browser.new_page.return_value
    page.url = "https://example.test/"
    page.is_closed.return_value = True
    monkeypatch.setattr(api,"sync_playwright",pw)
    assert not assess.capture_categories(page.url,90)
    page.wait_for_timeout.assert_not_called()
    browser.close.assert_called_once()


def test_cookie_policy_graph(tmp_path):
    from web_chain_cli.privacy_graph import Counts, enrich, graph, policy_rules
    counts = Counts()
    key = "other_origin_image_request"
    counts[key] = 1
    report = assess.build_report("https://example.test/", counts)
    rules = {key: {"expected": True,"allow_set_cookie": False}}
    enrich(report, counts, rules)
    assert "cookie evidence incomplete" in report["observations"][0]["comparisons"]
    counts.responses[key] = counts.cookies[key] = 1
    report = assess.build_report("https://example.test/", counts)
    enrich(report, counts, rules)
    assert report["observations"][0]["comparisons"] == ["expected category","cookie policy conflict"]
    report["generation"] = {"assessments":[{"decision":"review","citations":["R1"]}]}
    data = graph(report)
    assert all(e["source"] in data["nodes"] and e["target"] in data["nodes"] for e in data["edges"])
    assert {e["relation"] for e in data["edges"]} == {"observed","summarizes","policy comparison","aggregate","cites"}
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({key: {"expected":"private"}}))
    with pytest.raises(ValueError):
        policy_rules(bad)


@pytest.mark.parametrize("kind, state, retained", [
    ("same_origin_image_request", "not observed", True),
    ("same_origin_image_request", "unknown", False),
    ("same_origin_document_request", "not observed", False)])
def test_privacy_proposals(monkeypatch, kind, state, retained):
    from web_chain_cli.privacy_review import propose
    from web_chain_cli.privacy_graph import graph
    counts = assess.Counts()
    counts["other_origin_image_request"] = counts[kind] = 1
    counts.cookies["other_origin_image_request"] = 1
    counts.responses["other_origin_image_request"] = 1
    if state != "unknown":
        counts.responses[kind] = 1
    report = assess.build_report("https://example.test", counts)
    assess.enrich(report, counts, {})
    response = dict(findings=[dict(id=f"F{i}", claim=f"Observation {i}", limits="Unknown",
                                   citations=[f"E{i}"]) for i in (1,2)],
                    hypotheses=[dict(id="H1", claim="Difference", limits="Unknown",
                                     findings=["F1","F2"],citations=["E1","E2"])])
    monkeypatch.setattr(llm_client,"_call_groq",lambda *a, **k: json.dumps(response))
    gen, case = propose(report)
    assert len(case["findings"]) == 2
    assert bool(case["hypotheses"]) == retained
    assert gen["withheld"] == int(not retained)
    report.update(generation=gen, review_case=case)
    assert ("H1" in graph(report)["nodes"]) == retained
