from reasoning.react_loop import _get_fallback_hypotheses
from validation.validator import _check_expect


def test_php_form_fallback_uses_form_encoding_and_cookie_session():
    findings = [
        {"type": "endpoint", "value": "http://target/login.php", "detail": "method=POST"},
        {"type": "endpoint", "value": "http://target/register.php", "detail": "method=POST"},
    ]
    hypotheses = _get_fallback_hypotheses(findings)
    sqli = hypotheses["sqli_auth_bypass_to_idor"].steps
    assert sqli[0]["body_format"] == "form"
    assert sqli[0]["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert "extract" not in sqli[0]
    assert sqli[1]["headers"] == {}


def test_redirect_error_is_not_a_successful_login():
    class Response:
        status_code = 302
        text = ""
        headers = {"Location": "index.php?error=1"}

    ok, reason = _check_expect(Response(), {
        "expect": {
            "status_in": [200, 302],
            "header_does_not_contain": {"Location": ["error=1"]},
        }
    })
    assert not ok
    assert "does_not_contain" in reason


def test_upload_family_uses_discovered_multipart_form_and_benign_canary():
    findings = [{
        "type": "discovered_endpoint", "value": "http://target/upload.php",
        "detail": {
            "reference_kind": "form", "method": "POST",
            "enctype": "multipart/form-data", "file_input_names": ["image"],
        },
    }]
    hypotheses = _get_fallback_hypotheses(findings)
    upload = hypotheses["file_upload_to_rce"]
    assert upload.steps[0]["path"] == "/upload.php"
    assert upload.steps[0]["files"]["image"]["filename"] == "canary.jpg"
    assert upload.steps[0]["action"] == "upload_variants"
    assert len(upload.steps[0]["variants"]) == 15
    assert all("shell" not in str(variant).lower() for variant in upload.steps[0]["variants"])


def test_multipart_signal_enables_upload_family():
    from reasoning.react_loop import _chain_has_signal

    findings = [{
        "type": "discovered_endpoint", "value": "http://target/upload.php",
        "detail": {"reference_kind": "form", "enctype": "multipart/form-data",
                   "file_input_names": ["image"]},
    }]
    assert _chain_has_signal("file_upload_to_rce", findings)
