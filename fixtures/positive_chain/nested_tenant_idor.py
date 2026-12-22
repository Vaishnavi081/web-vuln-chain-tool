"""Held-out loopback app with nested tenant and document routes."""

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class NestedTenantIdorServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, enforce_owner=False):
        self.accounts = {}
        self.sessions = {}
        self.documents = {}
        self.next_id = 1
        self.enforce_owner = enforce_owner
        super().__init__(server_address, NestedTenantIdorHandler)


class NestedTenantIdorHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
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
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        return self.server.sessions.get(token)

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/identity/enroll":
            mail, secret = body.get("mail"), body.get("secret")
            if not isinstance(mail, str) or not isinstance(secret, str):
                self._send_json(400, {"error": "mail and secret required"})
                return
            account = {"id": self.server.next_id, "mail": mail, "secret": secret}
            self.server.next_id += 1
            self.server.accounts[mail] = account
            self._send_json(201, {"principal": {"id": account["id"]}})
            return
        if route == "/security/sessions":
            account = self.server.accounts.get(body.get("mail"))
            if not account or account["secret"] != body.get("secret"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(18)
            self.server.sessions[token] = account
            self._send_json(200, {"authentication": {
                "access": {"token": token},
                "principal": {"id": account["id"], "category": "member"},
            }})
            return
        if route == "/tenants/alpha/documents":
            account = self._account()
            if not account:
                self._send_json(401, {"error": "sign in required"})
                return
            document_id = self.server.next_id
            self.server.next_id += 1
            document = {
                "identity": {"document": document_id},
                "data": {"caption": body.get("caption")},
                "ownership": {"principal": {"id": account["id"]}},
            }
            self.server.documents[str(document_id)] = document
            self._send_json(201, {"payload": document})
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self):
        route = urlsplit(self.path).path
        prefix = "/vault/documents/"
        if not route.startswith(prefix):
            self._send_json(404, {"error": "not found"})
            return
        account = self._account()
        if not account:
            self._send_json(401, {"error": "sign in required"})
            return
        document = self.server.documents.get(route[len(prefix):])
        if document is None:
            self._send_json(404, {"error": "not found"})
            return
        owner_id = document["ownership"]["principal"]["id"]
        if self.server.enforce_owner and owner_id != account["id"]:
            self._send_json(403, {"error": "forbidden"})
            return
        self._send_json(200, {"payload": document})

    def log_message(self, *_args):
        pass
