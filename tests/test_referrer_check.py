from types import SimpleNamespace

import pytest

from benchmarking import referrer_check


@pytest.mark.parametrize("answer,after,outcome", [
    ("", None, "skipped"),
    ("S2+E1+E2", (200, "http://app", None), "skipped"),
    ("S1+E1+E2", None, "inconclusive"),
    ("S1+E1+E2", (403, "http://app", None), "inconclusive"),
    ("S1+E1+E2", (200, None, None), "inconclusive"),
    ("S1+E1+E2", (200, "http://app", "http://app/"), "referrer_still_present"),
    ("S1+E1+E2", (200, "http://app", None), "referrer_suppressed"),
])
def test_approved_control(monkeypatch, answer, after, outcome):
    sample = ("http://app/", "http://recipient/data?q=exact", 200, "http://app")
    event = dict(id="E2", kind="outbound_referrer", method="GET", initiating_document="E1",
                 referer_state="contains initiating origin", status=200, destination="http://recipient")
    session = SimpleNamespace(events=[event], referrer_samples={"E2": sample})
    calls = []
    def control(*args):
        calls.append(args)
        return after
    monkeypatch.setattr("builtins.input", lambda prompt: answer)
    monkeypatch.setattr(referrer_check, "control", control)
    link = dict(evidence=["S1", "E1", "E2"], status="pending_review")
    result, = referrer_check.approved_checks(session, [{"matcher": "referrer-policy"}],
                                              [{"links": [link]}], 10, False)
    assert result["outcome"] == outcome
    assert calls == ([] if outcome == "skipped" else [(*sample[:2], 10, False)])
