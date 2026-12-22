from validation.discovery import (
    extract_response_references,
    has_credential_pair_in_html_comment,
    extract_credential_candidate,
)


def test_extracts_same_origin_forms_and_assets_without_following_external_links():
    body = """
      <form method="post" action="../submit.php">
        <input name="email"><input name="password">
      </form>
      <a href="/dashboard#top">Dashboard</a>
      <script src="/static/app.js"></script>
      <link href="https://example.test/site.css" rel="stylesheet">
      <a href="https://other.test/nope">outside</a>
      <a href="javascript:void(0)">ignored</a>
    """
    found = extract_response_references(body, "https://example.test/auth/login")
    assert found == [
        {"kind": "form", "url": "https://example.test/submit.php", "method": "POST",
         "input_names": ["email", "password"], "enctype": "", "file_input_names": []},
        {"kind": "link", "url": "https://example.test/dashboard"},
        {"kind": "script", "url": "https://example.test/static/app.js"},
        {"kind": "stylesheet", "url": "https://example.test/site.css"},
    ]


def test_actionless_form_points_to_current_document_and_deduplicates():
    body = '<form enctype="multipart/form-data"><input type="file" name="image"><input name="q"></form><a href="/search#one">x</a><a href="/search#two">y</a>'
    found = extract_response_references(body, "http://example.test/search")
    assert found == [
        {"kind": "form", "url": "http://example.test/search", "method": "GET",
         "input_names": ["image", "q"], "enctype": "multipart/form-data",
         "file_input_names": ["image"]},
        {"kind": "link", "url": "http://example.test/search"},
    ]


def test_extracts_textarea_name_as_form_input():
    found = extract_response_references(
        '<form method="post" action="/execute"><textarea name="code"></textarea></form>',
        "https://example.test/",
    )
    assert found[0]["input_names"] == ["code"]


def test_extracts_same_origin_inline_javascript_request_targets():
    body = """
      <form><input name="email"><input name="password"></form>
      <script>
        fetch('/login', {method: 'POST', body: JSON.stringify(data)});
        const xhr = new XMLHttpRequest(); xhr.open('GET', '/dashboard');
        axios.get('/profile');
        fetch('https://other.test/nope');
      </script>
    """
    found = extract_response_references(body, "http://example.test/")
    assert {(
        item["kind"], item.get("method", "GET"), item["url"]
    ) for item in found} >= {
        ("script_request", "POST", "http://example.test/login"),
        ("script_request", "GET", "http://example.test/dashboard"),
        ("script_request", "GET", "http://example.test/profile"),
    }
    assert all("other.test" not in item["url"] for item in found)


def test_extracts_angular_httpclient_routes_from_javascript_bundles():
    body = """
      (() => {
        this.http.post(this.hostServer + `/rest/user/login`, credentials).pipe();
        this.http.get(this.hostServer + '/api/Users');
      })();
    """
    found = extract_response_references(body, "http://example.test/main.js")
    assert {
        (item["method"], item["url"])
        for item in found if item["kind"] == "script_request"
    } == {
        ("POST", "http://example.test/rest/user/login"),
        ("GET", "http://example.test/api/Users"),
    }


def test_extracts_inline_request_contract_without_values():
    body = """
      <script>
        const formData = { email: emailInput.value, password: passwordInput.value };
        fetch('/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(formData)
        });
      </script>
    """
    found = extract_response_references(body, "http://example.test/")
    login = next(item for item in found if item["kind"] == "script_request")
    assert login["method"] == "POST"
    assert login["content_type"] == "application/json"
    assert login["body_shape"] == "json"
    assert login["body_fields"] == ["email", "password"]
    assert "emailInput" not in str(login) and "passwordInput" not in str(login)


def test_credential_pair_detection_requires_same_html_comment_and_redacts_values():
    page = "<!-- Email: guest@example.test Password: guest -->"
    assert has_credential_pair_in_html_comment(page)
    assert not has_credential_pair_in_html_comment(
        "<!-- Email: guest@example.test --><!-- Password: guest -->"
    )
    assert not has_credential_pair_in_html_comment(
        "<p>Email: guest@example.test Password: guest</p>"
    )


def test_credential_candidate_supports_inline_json_and_hidden_fields():
    inline = extract_credential_candidate(
        '<script>const email="guest@example.test"; const password="guestpw";</script>'
    )
    assert inline["kind"] == "inline_credential_pair"
    assert inline["username"] == "guest@example.test"

    json_pair = extract_credential_candidate('{"email":"a@example.test","password":"pw"}')
    assert json_pair["kind"] == "json_credential_pair"

    hidden = extract_credential_candidate(
        '<input type="hidden" name="email" value="a@example.test">'
        '<input type="hidden" name="password" value="pw">'
    )
    assert hidden["kind"] == "hidden_form_pair"


def test_credential_candidate_supports_debug_headers_and_redacts_single_secrets():
    pair = extract_credential_candidate(
        "", {"X-Debug-User": "guest", "X-Debug-Password": "guestpw"}
    )
    assert pair["kind"] == "response_header_pair"
    assert pair["password"] == "guestpw"

    secret = extract_credential_candidate("", {"X-Api-Key": "key-value-123"})
    assert secret["kind"] == "response_header_secret"
    assert secret.get("username") is None
