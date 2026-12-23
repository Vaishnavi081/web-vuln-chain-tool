"""Small loopback-only archive app for browser-recorder integration tests."""

from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


_PAGE = """<!doctype html>
<meta charset="utf-8">
<title>Archive workflow test</title>
<a href="/help">Help</a>
<label>Account <input id="account" value="operator-demo"></label>
<label>Password <input id="password" type="password" value="capture-secret-value"></label>
<button id="login" onclick="login()">Log in</button>
<label>Archive label <input id="label" value="workflow-sample"></label>
<button id="create" onclick="createArchive()">Create archive</button>
<button id="read" onclick="readArchive()">Read archive</button>
<output id="result"></output>
<script>
let authorization = '';
let archiveRef = '';
async function login() {
  const response = await fetch('/api/session', {method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({account: document.querySelector('#account').value,
                          password: document.querySelector('#password').value})});
  const value = await response.json();
  authorization = 'Bearer ' + value.session.access_token;
  document.querySelector('#result').textContent = 'session established';
}
async function createArchive() {
  const response = await fetch('/api/archives', {method: 'POST',
    headers: {'content-type':'application/json', 'authorization': authorization},
    body: JSON.stringify({label: document.querySelector('#label').value})});
  const value = await response.json();
  archiveRef = value.archive.ref;
  document.querySelector('#result').textContent = 'archive created';
}
async function readArchive() {
  const response = await fetch('/api/archive?archiveRef=' + encodeURIComponent(archiveRef),
    {headers: {'authorization': authorization}});
  const value = await response.json();
  document.querySelector('#result').textContent = value.archive.ref;
}
</script>"""


class BrowserWorkflowServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address):
        self.sessions = {}
        self.archives = {}
        super().__init__(server_address, BrowserWorkflowHandler)


class BrowserWorkflowHandler(BaseHTTPRequestHandler):
    def _json(self, status: int, value: dict, *, token: str | None = None) -> None:
        payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        if token:
            self.send_header("Set-Cookie", f"browser_demo={token}; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(payload)

    def _principal(self):
        value = self.headers.get("Authorization", "")
        token = value.removeprefix("Bearer ")
        return self.server.sessions.get(token)

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/":
            payload = _PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if parsed.path == "/api/archive":
            principal = self._principal()
            reference = parse_qs(parsed.query).get("archiveRef", [None])[0]
            archive = self.server.archives.get(reference)
            if principal is None or archive is None:
                self._json(404, {"error": "archive unavailable"})
                return
            self._json(200, {"archive": archive})
            return
        if parsed.path == "/help":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<title>Help</title>")
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        route = urlsplit(self.path).path
        try:
            size = min(int(self.headers.get("Content-Length", "0")), 16384)
            body = json.loads(self.rfile.read(size) or b"{}")
        except (ValueError, json.JSONDecodeError):
            body = {}
        if route == "/api/session":
            if body.get("account") != "operator-demo" or body.get("password") != "capture-secret-value":
                self._json(401, {"error": "invalid login"})
                return
            token = secrets.token_urlsafe(20)
            principal = {"id": "SUBJECT-4107", "account": "operator-demo"}
            self.server.sessions[token] = principal
            self._json(200, {"session": {"access_token": token, "subject": {"id": principal["id"]}}}, token=token)
            return
        if route == "/api/archives":
            principal = self._principal()
            if principal is None:
                self._json(401, {"error": "login required"})
                return
            reference = "ARC-" + secrets.token_hex(5).upper()
            archive = {"ref": reference, "label": body.get("label", ""), "submittedBy": principal["id"]}
            self.server.archives[reference] = archive
            self._json(201, {"archive": archive})
            return
        self._json(404, {"error": "not found"})

    def log_message(self, *_args):
        pass
