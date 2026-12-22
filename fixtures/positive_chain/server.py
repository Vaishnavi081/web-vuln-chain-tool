"""Loopback-only fixture for a mass-assignment-to-admin chain."""

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class PositiveMassAssignmentServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address):
        self.accounts = {}
        self.tokens = {}
        super().__init__(server_address, PositiveMassAssignmentHandler)


class PositiveMassAssignmentHandler(BaseHTTPRequestHandler):
    server_version = "PositiveChainFixture/1.0"

    def _send_json(self, status, payload):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 65536)
            value = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/register":
            email = body.get("email")
            password = body.get("password")
            if not isinstance(email, str) or not isinstance(password, str):
                self._send_json(400, {"error": "email and password required"})
                return
            role = body.get("role", "customer")
            if not isinstance(role, str):
                role = "customer"
            self.server.accounts[email] = {"password": password, "role": role}
            self._send_json(201, {"status": "success", "data": {"email": email, "role": role}})
            return

        if route == "/login":
            email = body.get("email")
            account = self.server.accounts.get(email)
            if not account or account["password"] != body.get("password"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(18)
            self.server.tokens[token] = account["role"]
            self._send_json(200, {"access_token": token})
            return

        self._send_json(404, {"error": "not found"})

    def do_GET(self):
        if urlsplit(self.path).path != "/admin":
            self._send_json(404, {"error": "not found"})
            return
        authorization = self.headers.get("Authorization", "")
        token = authorization.removeprefix("Bearer ")
        if self.server.tokens.get(token) != "admin":
            self._send_json(403, {"error": "forbidden"})
            return
        self._send_json(200, {"role": "admin", "admin": True})

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    server = PositiveMassAssignmentServer(("127.0.0.1", 8766))
    print("Positive chain fixture listening on http://127.0.0.1:8766")
    server.serve_forever()
