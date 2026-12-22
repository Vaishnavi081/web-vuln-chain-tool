"""Loopback-only mass-assignment fixture with unrelated routes and field names."""

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class AlternateMassAssignmentServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, allow_privilege_assignment=True):
        self.accounts = {}
        self.sessions = {}
        self.allow_privilege_assignment = allow_privilege_assignment
        super().__init__(server_address, AlternateMassAssignmentHandler)


class AlternateMassAssignmentHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = min(int(self.headers.get("Content-Length", "0")), 65536)
        try:
            value = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            value = {}
        return value if isinstance(value, dict) else {}

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._body()
        if route == "/identity/new":
            handle, passphrase = body.get("handle"), body.get("passphrase")
            if not isinstance(handle, str) or not isinstance(passphrase, str):
                self._send_json(400, {"error": "credentials required"})
                return
            permission = (body.get("permission", "member")
                          if self.server.allow_privilege_assignment else "member")
            account = {"id": len(self.server.accounts) + 1, "handle": handle,
                       "passphrase": passphrase, "permission": permission}
            self.server.accounts[handle] = account
            self._send_json(201, {"account": {
                "principal": account["id"], "permission": permission,
            }})
            return
        if route == "/sessions":
            account = self.server.accounts.get(body.get("handle"))
            if not account or account["passphrase"] != body.get("passphrase"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(18)
            self.server.sessions[token] = account
            self._send_json(200, {"session": {"token": token}})
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self):
        if urlsplit(self.path).path != "/control":
            self._send_json(404, {"error": "not found"})
            return
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        account = self.server.sessions.get(token)
        if not account or account.get("permission") != "root":
            self._send_json(403, {"error": "forbidden"})
            return
        self._send_json(200, {"security": {"access": "root"}})

    def log_message(self, *_args):
        pass
