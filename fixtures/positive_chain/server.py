"""Loopback-only fixture for a mass-assignment-to-admin chain."""

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class PositiveMassAssignmentServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, allow_privilege_assignment=True):
        self.accounts = {}
        self.tokens = {}
        self.objects = {}
        self.next_id = 1
        self.enforce_object_owner = False
        self.allow_privilege_assignment = allow_privilege_assignment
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

    def _account(self):
        authorization = self.headers.get("Authorization", "")
        token = authorization.removeprefix("Bearer ")
        return self.server.tokens.get(token)

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/register":
            email = body.get("email")
            password = body.get("password")
            if not isinstance(email, str) or not isinstance(password, str):
                self._send_json(400, {"error": "email and password required"})
                return
            role = (body.get("role", "customer")
                    if self.server.allow_privilege_assignment else "customer")
            if not isinstance(role, str):
                role = "customer"
            account = {"id": self.server.next_id, "email": email,
                       "password": password, "role": role}
            self.server.next_id += 1
            self.server.accounts[email] = account
            self._send_json(201, {"status": "success", "data": {
                "id": account["id"], "email": email, "role": role,
            }})
            return

        if route == "/login":
            email = body.get("email")
            account = self.server.accounts.get(email)
            if not account or account["password"] != body.get("password"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(18)
            self.server.tokens[token] = account
            self._send_json(200, {"access_token": token,
                                  "principal_id": account["id"],
                                  "principal_role": account["role"]})
            return

        if route == "/objects":
            account = self._account()
            if not account:
                self._send_json(401, {"error": "authentication required"})
                return
            object_id = self.server.next_id
            self.server.next_id += 1
            obj = {"id": object_id, "ownerId": account["id"],
                   "label": body.get("label")}
            self.server.objects[str(object_id)] = obj
            self._send_json(201, obj)
            return

        self._send_json(404, {"error": "not found"})

    def do_GET(self):
        route = urlsplit(self.path).path
        if route == "/admin":
            authorization = self.headers.get("Authorization", "")
            token = authorization.removeprefix("Bearer ")
            account = self.server.tokens.get(token)
            if not account or account.get("role") != "admin":
                self._send_json(403, {"error": "forbidden"})
                return
            self._send_json(200, {"role": "admin", "admin": True})
            return
        if route.startswith("/objects/"):
            account = self._account()
            if not account:
                self._send_json(401, {"error": "authentication required"})
                return
            obj = self.server.objects.get(route.rsplit("/", 1)[-1])
            if not obj:
                self._send_json(404, {"error": "not found"})
                return
            if self.server.enforce_object_owner and account["id"] != obj["ownerId"]:
                self._send_json(403, {"error": "forbidden"})
                return
            self._send_json(200, obj)
            return
        self._send_json(404, {"error": "not found"})

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    server = PositiveMassAssignmentServer(("127.0.0.1", 8766))
    print("Positive chain fixture listening on http://127.0.0.1:8766")
    server.serve_forever()
