import builtins
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from benchmarking import referrer_check


def test_referrer_module_does_not_require_playwright_for_import(monkeypatch):
    real_import = builtins.__import__

    def fail_playwright(name, *args, **kwargs):
        if name.startswith("playwright"):
            raise ModuleNotFoundError("No module named 'playwright'", name="playwright")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fail_playwright)
    with pytest.raises(referrer_check.PlaywrightUnavailable):
        referrer_check.control("https://app.example/", "https://recipient.example/data", 1, True)


def test_compatibility_import_succeeds_in_fresh_process_without_playwright():
    script = '''
import builtins
real_import = builtins.__import__
def deny_playwright(name, *args, **kwargs):
    if name == "playwright" or name.startswith("playwright."):
        raise ModuleNotFoundError("No module named 'playwright'", name="playwright")
    return real_import(name, *args, **kwargs)
builtins.__import__ = deny_playwright
import benchmarking.referrer_check as referrer_check
assert referrer_check.PlaywrightUnavailable
'''
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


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
