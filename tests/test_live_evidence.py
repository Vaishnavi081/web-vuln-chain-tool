import json

from benchmarking import live_evidence, monitor


def test_scope_dedup_review_and_redaction(monkeypatch, tmp_path):
    def capture(session, url, seconds):
        session.observe("json_value", "https://outside.example/items")
        session.observe("json_value", url + "/private-route?secret=MUST_NOT_LOG")
        session.observe("json_value", url + "/private-route?variant=2")
        session.observe("visible_text", url + "/catalog")
    monkeypatch.setattr(live_evidence, "capture", capture)
    # Exercise the CLI without requiring a browser installation for unit tests.
    import sys
    from types import SimpleNamespace
    monkeypatch.setitem(sys.modules, "playwright.sync_api", SimpleNamespace(Error=RuntimeError))
    answers = iter(["e", "public catalog"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    output = tmp_path / "report.json"
    assert monitor.main(["--evidence", "https://example.test", "--marker", "QA-MARK",
                         "-o", str(output)]) == 0
    raw = output.read_text()
    assert all(value not in raw for value in ["QA-MARK", "private-route", "MUST_NOT_LOG"])
    report = json.loads(raw)
    assert len(report["observations"]) == 2
    assert report["reviews"] == [dict(evidence=["E1", "E2"], verdict="expected_sharing", reason="public catalog")]
    assert report["effect"] == "unverified"


def test_different_records_do_not_link():
    session = live_evidence.Session("https://example.test", "record-42")
    for value in [{"nested": ["record-42"]}, {"otherField": ["record-420"]}]:
        if live_evidence.has_value(value, session.marker):
            session.observe("json_value", "https://example.test/records")
    assert len(session.events) == 1 and not session.links


def test_auto_discovery_requires_same_origin_exact_match_and_explains_risk():
    session = live_evidence.Session("https://example.test")
    address = "synthetic@example.invalid"
    url = "https://example.test/randomized"
    session.inspect_json(url, {"arbitrary": [{"unknown": address}]}, "max-age=20, public")
    session.inspect_lines("https://another.test/", [address])
    session.inspect_lines(url, ["prefix " + address, "unrelated"])
    assert not session.links
    session.inspect_lines(url, [address, address])
    assert len(session.candidates) == 1
    candidate = session.candidates[0]
    assert candidate["category"] == "possible personal-data exposure"
    assert "entitlement" in candidate["review_question"] and "cache" in candidate["review_question"]
    assert candidate["evidence"] == ["E1", "E2"]
    assert address not in repr((session.sources, session.events, session.candidates))


def test_cross_origin_matching_and_report():
    home = "https://shop.example"
    dest = "https://metrics.example/collect"
    value = "synthetic-reference"
    url = dest + "?tag=" + value
    session = live_evidence.Session(home)
    assert not session.outbound_matches(home, url)
    session.inspect_json(home + "/items", {"ref": value}, "")
    session.inspect_page_url(home + "?ref=" + value)
    assert not session.outbound_matches(home, home + ":443/?tag=" + value)
    assert not session.outbound_matches(dest, url)
    assert not session.outbound_matches(home, url + "extra")
    for field, target, mime, body in [
            ("query", url, "", None),
            ("form", dest, "application/x-www-form-urlencoded", b"tag=synthetic%2Dreference"),
            ("JSON body", dest, "application/json", b'{"extra":["synthetic-reference"]}')]:
        matches = session.outbound_matches(home, target, mime, body)
        assert len(matches) == 2
        session.record_outbound(target, "POST", 204, matches)
        session.record_outbound(target, "POST", 204, matches)
        assert session.events[-1]["location"] == field
    assert len(session.links) == 6
    report = json.dumps([session.events, session.candidates])
    assert value not in report and "/collect" not in report
    assert "https://metrics.example:443" in report and "approved" in report


def test_failed_and_successful_matches_keep_distinct_response_evidence():
    home = "https://docs.example"
    value = "https://spec.example/catalog.json"
    target = "https://badge.example/icon?url=" + value
    session = live_evidence.Session(home)
    session.inspect_json(home + "/settings", {"url": value}, "")
    matches = session.outbound_matches(home, target)
    for _ in range(2):
        session.record_outbound(target, "GET", None, matches, outcome="blocked_by_orb")
    session.record_outbound(target, "GET", 200, matches)
    assert len(session.links) == 2
    assert [(e["response_outcome"], e["status"]) for e in session.events[1:]] == [
        ("blocked_by_orb", None), ("response_observed", 200)]
    assert "No response status observed" in session.candidates[0]["basis"]
    assert value not in json.dumps(session.candidates)


def test_configured_api_matches_one_record_and_keeps_origins_separate():
    home = "https://app.example"
    api = "https://api.example"
    session = live_evidence.Session(home, api_origins=[api])
    data = [{"label": "Sample title", "options": [{"size": "small", "style": "bound"}]},
            {"label": "Other title"}]
    target = "https://sink.example/event?ep.value=Sample+title+small+bound"
    session.inspect_json("https://other.example/data", data, "")
    assert not session.outbound_matches(home, target)
    session.inspect_json(api + "/data", data, "")
    assert session.route_id(home + "/data") != session.route_id(api + "/data")
    assert not session.outbound_matches(home, target.replace("Sample", "Other"))
    matches = session.outbound_matches(home, target)
    assert len(matches) == 1
    session.record_outbound(target, "POST", 204, matches)
    assert session.events[-1]["field"] == "ep.value"
    assert "Sample title" not in repr((session.events, session.sources, session.candidates))


def test_recent_click_matches_plain_json_only_on_its_source_route(monkeypatch):
    home = "https://app.example"
    dst = "https://collector.example/events"
    session = live_evidence.Session(home)
    now = [10]
    monkeypatch.setattr(live_evidence.time, "monotonic", lambda: now[0])
    label = "Sample option label"
    body = json.dumps({"event": {"text": label}}).encode()
    def match(url=home, data=body):
        return session.outbound_matches(url, dst, "text/plain;charset=UTF-8", data)
    assert not match()
    session.inspect_click(home, label)
    assert not match(home + "/other")
    assert not match(data=label.encode())
    matches = match()
    assert len(matches) == 1 and matches[0][4] == "event.text"
    session.record_outbound(dst, "POST", 204, matches)
    assert label not in repr((session.last_click, session.events, session.candidates))
    now[0] += 6
    assert not match()
