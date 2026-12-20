import json

from web_chain_cli.report import render


def test_report_renders_summary_failure_and_next_steps():
    report = render({
        "target": "http://example.test",
        "metrics": {"scanner_completion": "complete"},
        "findings": [{"type": "endpoint", "value": "http://example.test/login", "source": "katana"}],
        "hypotheses_proposed": [{
            "chain_type": "example_family", "source": "fallback", "confidence": 0.0,
            "reasoning": "test reasoning", "status": "failed",
            "steps": [{"method": "GET", "path": "/admin", "expect": {"status": 200}}],
            "evidence": [{"ok": False, "status_code": 404, "reason": "status 404==200:False",
                          "body_preview": "Cannot GET /admin"}],
        }],
        "chains_confirmed": [],
    })
    assert "# Analysis Report" in report
    assert "example_family" in report
    assert "Failure analysis: step 1" in report
    assert "login/signup boundary" in report


def test_report_synthesis_uses_observed_stack_not_challenge_name():
    report = render({
        "target": "http://flask.example",
        "findings": [{"type": "endpoint", "value": "/login", "detail": "X-Powered-By: Flask"}],
        "hypotheses_proposed": [{"chain_type": "sqli_auth_bypass_to_idor", "source": "fallback",
                                 "status": "failed", "steps": [], "evidence": []}],
        "chains_confirmed": [],
    })
    assert "Failed families are unsupported" in report
    assert "login/signup boundary" in report
    assert "Secret Box" not in report


def test_report_distinguishes_php_from_generic_x_powered_by():
    report = render({
        "target": "http://php.example",
        "findings": [{"type": "live_response", "value": "/login.php",
                      "detail": {"header_names": ["x-powered-by: PHP/8.2.33"]}}],
        "hypotheses_proposed": [], "chains_confirmed": [],
    })
    assert "PHP/Apache" in report
    assert "Express/Node" not in report


def test_report_explains_discovered_endpoint_boundary():
    report = render({
        "target": "http://example.test",
        "findings": [{"type": "discovered_endpoint", "value": "http://example.test/next"}],
        "hypotheses_proposed": [], "chains_confirmed": [],
    })
    assert "Response-driven discovery recorded 1 same-origin endpoint reference" in report
    assert "not a confirmed vulnerability" in report
