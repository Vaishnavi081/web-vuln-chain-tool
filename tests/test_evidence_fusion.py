import json

import pytest

from benchmarking import monitor
from benchmarking.evidence_fusion import correlate
from benchmarking.live_evidence import Session


def sample_capture(session, url, seconds):
    session.inspect_json(url + "/items?key=secret", {"contact": "example@example.invalid"}, "", [])
    session.inspect_lines(url, ["example@example.invalid"])


def findings():
    return [dict(type="access_control", value=url, source="ffuf", detail="sensitive scanner detail")
            for url in ("https://example.test/items?q=private", "https://other.test/items",
                        "https://example.test/elsewhere")]


def test_combined_cli(monkeypatch, tmp_path):
    import reasoning.llm_client as client
    from benchmarking import live_evidence
    pytest.importorskip("playwright.sync_api")
    monkeypatch.setattr(live_evidence, "capture", sample_capture)
    prompts = []
    def model(prompt, **kwargs):
        prompts.append(prompt)
        return json.dumps(dict(scanner_id="S1", browser_link=["E1","E2"],
                               assessments={"S1":"Both sources observed the header absence; impact unknown."}))
    monkeypatch.setattr(client, "ask_llm", model)
    answers = iter(["u", "Ownership unknown"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    scan = tmp_path / "scan.json"
    out = tmp_path / "review.json"
    rows = findings()
    rows[0].update(rule="http-missing-security-headers", matcher="content-security-policy",
                   response_context={"matcher_status": True})
    scan.write_text(json.dumps(dict(target="https://example.test", findings=rows)))
    assert monitor.main(["--evidence", "https://example.test", "--scanner-report", str(scan),
                         "-o", str(out)]) == 0
    result = json.loads(out.read_text())["scanner_review"]["results"][0]
    assert [r["id"] for r in result["retrieved"]] == ["S1"]
    assert [link["status"] for link in result["links"]] == ["observed_match"]
    assert result["status"] == "unsupported_selection_abstained"
    assert result["header_checks"]["S1"]["configuration_corroborated"]
    assert result["header_checks"]["S1"]["unmet"] == ["resource", "direction", "effect"]
    assert result["observed_scope"]["effect"] == "matching text visible"
    assert len(prompts) == 1
    for secret in ("example.test", "example.invalid", "private", "sensitive scanner detail"):
        assert secret not in prompts[0]


def test_no_cross_route_or_invented_citations():
    session = Session("https://example.test")
    sample_capture(session, "https://example.test", 1)
    assert correlate(session, findings()[1:], lambda _: pytest.fail())[0]["status"] == "no_relevant_scanner_evidence"
    assert correlate(session, findings(), lambda _: "S999")[0]["status"] == "invalid_model_citation"
    def response(selected):
        return dict(scanner_id=selected,browser_link=["E1","E2"],assessments={"S1":"Only the route matches."})
    assert correlate(session, findings(), lambda _: response(None))[0]["status"] == "model_abstained"
    assert correlate(session, findings(), lambda _: response("S1"))[0]["status"] == "unsupported_selection_abstained"
    assert correlate(session, findings(), lambda _: dict(response("S1"), assessments={"S1":"E99 confirms it."}))[0]["status"] == "invalid_model_citation"


def test_matcher_aware_ranking_and_prompt():
    session = Session("https://example.test")
    sample_capture(session, "https://example.test", 1)
    names = ["referrer-policy", "content-security-policy", "permissions-policy",
             "strict-transport-security", "cross-origin-resource-policy", "cross-origin-opener-policy"]
    rows = [dict(findings()[0], rule="http-missing-security-headers", matcher=name,
                 response_context={"status": 200, "media_type": "application/json", "secret": "private"})
            for name in names]
    calls = []
    result = correlate(session, rows, lambda ctx: calls.append(ctx))[0]
    ranked = [r["matcher"] for r in result["ranking"]]
    assert len(set(ranked)) == 6
    assert ranked == [r["matcher"] for r in correlate(session, rows[::-1], lambda _: None)[0]["ranking"]]
    assert ranked[:5] == [r["matcher"] for r in calls[0]["scanner_records"]]
    assert calls[0]["scanner_records"][0]["response_context"] == {"status": 200, "media_type": "application/json"}


@pytest.mark.parametrize(("present", "state", "eligible"), [
    (False, "contains initiating origin", True),
    (True, "contains initiating origin", False),
    (False, "absent", False),
    (False, "unknown", False),
])
def test_referrer_review_uses_initiating_document(present, state, eligible):
    session = Session("https://example.test")
    session.record_referrer("https://example.test/catalog?private", present,
                            "https://recipient.test/collect", "GET", 204, state, document_status=200)
    finding = dict(findings()[0], rule="http-missing-security-headers", matcher="referrer-policy",
                   response_context={"matcher_status": True, "status": 200, "media_type": "text/html"})
    rows = [finding, dict(finding, value="https://example.test/catalog")]
    def review(context):
        assert [row["id"] for row in context["scanner_records"]] == ["S2"]
        assert ("S2" in context["eligible"]) == eligible
        return dict(scanner_id="S2", browser_link=context["browser_link"],
                    assessments={"S2": "Check the intended recipient."})
    result, = correlate(session, rows, review)
    assert result["status"] == ("pending_review" if eligible else "unsupported_selection_abstained")
    assert "private" not in json.dumps([session.events, result])


def test_live_scan_wrapper_combines_independent_evidence(monkeypatch, tmp_path):
    from benchmarking import evidence_fusion, live_evidence
    from reasoning import llm_client

    url = "https://app.example/"
    finding = dict(value=url, type="access_control", source="header_scan",
                   rule="http-missing-security-headers", matcher="referrer-policy",
                   response_context={"matcher_status": True, "status": 200, "media_type": "text/html"})
    monkeypatch.setattr(evidence_fusion, "scan_headers",
                        lambda _: (dict(status=200, outcome="completed"), [finding]))
    monkeypatch.setattr(llm_client, "ask_llm", lambda *a, **k: pytest.fail("unexpected external call"))
    def capture(session, target, seconds):
        session.record_referrer(target, False, "https://recipient.example/item",
                                "GET", 200, "contains initiating origin", document_status=200)
    monkeypatch.setattr(live_evidence, "capture", capture)
    monkeypatch.setattr("builtins.input", lambda _: (_ for _ in ()).throw(EOFError()))
    path = tmp_path / "scan.json"
    assert monitor.main(["scan", url, "-o", str(path)]) == 0
    scan = json.loads(path.read_text())["scanner_review"]
    assert scan["findings"][0]["id"] == "S1"
    assert scan["results"][0]["links"][1]["evidence"] == ["S1", "E1", "E2"]
    assert scan["results"][0]["status"] == "pending_review"
