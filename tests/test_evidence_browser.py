"""Opt-in integration test using installed Chrome and a loopback fixture server."""
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
from threading import Thread

import pytest

from benchmarking.live_evidence import Session, capture


@pytest.mark.skipif(os.getenv("RUN_BROWSER_EVIDENCE") != "1", reason="requires Chrome and loopback")
@pytest.mark.parametrize(("marker", "expected"), [(None, 1), ("Orchid Atlas 47", 1), ("QA-SHELF-817", 0)])
def test_reading_room(monkeypatch, marker, expected):
    from playwright.sync_api import Page

    folder = Path(__file__).resolve().parents[1] / "data" / "evidence_demo"
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(folder))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    navigate = Page.goto

    def browse(page, *args, **kwargs):
        result = navigate(page, *args, **kwargs)
        page.get_by_role("button", name="Show featured title").click()
        return result

    monkeypatch.setattr(Page, "goto", browse)
    url = f"http://127.0.0.1:{server.server_port}"
    session = Session(url, marker)
    try:
        capture(session, url, 2, headless=True)
    finally:
        server.shutdown()
        server.server_close()
        worker.join()
    assert any(e["kind"] == "json_value" for e in session.events)
    assert len(session.links) == expected


@pytest.mark.skipif(os.getenv("RUN_BROWSER_EVIDENCE") != "1", reason="requires Chrome and loopback")
def test_two_origin_browser_transfer(monkeypatch):
    from contextlib import ExitStack
    from playwright.sync_api import Page

    folder = Path(__file__).resolve().parents[1] / "data" / "evidence_demo"
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(folder))
    with ExitStack() as stack:
        def start():
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            stack.callback(server.shutdown)
            return f"http://127.0.0.1:{server.server_port}"

        home, recipient = start(), start()
        navigate = Page.goto
        def browse(page, *args, **kwargs):
            result = navigate(page, *args, **kwargs)
            page.get_by_role("button", name="Show featured title").click()
            page.wait_for_selector("#title:not(:empty)")
            page.evaluate("""recipient => fetch(recipient + '/collection.json?ref=' +
                encodeURIComponent(document.querySelector('#title').textContent),
                {mode: 'no-cors'}).then(() => true)""", recipient)
            return result

        monkeypatch.setattr(Page, "goto", browse)
        session = Session(home)
        capture(session, home, 1, headless=True)
        sent = [event for event in session.events if event["kind"] == "cross_origin_request"]
        assert len(sent) == 1
        assert (sent[0]["destination"], sent[0]["status"]) == (recipient, 200)
        assert any(item["evidence"][1] == sent[0]["id"] for item in session.candidates)
