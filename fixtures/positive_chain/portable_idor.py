"""Second local app fixture with different routes and nested response shapes."""

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class PortableIdorServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, enforce_owner=False):
        self.accounts = {}
        self.sessions = {}
        self.records = {}
        self.next_id = 1
        self.enforce_owner = enforce_owner
        super().__init__(server_address, PortableIdorHandler)


class PortableIdorHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = min(int(self.headers.get("Content-Length", "0")), 65536)
        try:
            value = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            value = {}
        return value if isinstance(value, dict) else {}

    def _account(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        return self.server.sessions.get(token)

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/accounts":
            email, password = body.get("email"), body.get("password")
            if not isinstance(email, str) or not isinstance(password, str):
                self._send_json(400, {"error": "account credentials required"})
                return
            account = {"id": self.server.next_id, "email": email,
                       "password": password, "role": "member"}
            self.server.next_id += 1
            self.server.accounts[email] = account
            self._send_json(201, {"account": {"id": account["id"]}})
            return
        if route == "/sessions":
            account = self.server.accounts.get(body.get("email"))
            if not account or account["password"] != body.get("password"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(18)
            self.server.sessions[token] = account
            self._send_json(200, {"session": {"token": token, "account": {
                "id": account["id"], "role": account["role"],
            }}})
            return
        if route == "/records":
            account = self._account()
            if not account:
                self._send_json(401, {"error": "sign in required"})
                return
            record_id = self.server.next_id
            self.server.next_id += 1
            record = {"id": record_id, "tag": body.get("tag"),
                      "owner": {"accountId": account["id"]}}
            self.server.records[str(record_id)] = record
            self._send_json(201, {"record": record})
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self):
        path = urlsplit(self.path).path
        if not path.startswith("/records/"):
            self._send_json(404, {"error": "not found"})
            return
        account = self._account()
        if not account:
            self._send_json(401, {"error": "sign in required"})
            return
        record = self.server.records.get(path.rsplit("/", 1)[-1])
        if not record:
            self._send_json(404, {"error": "not found"})
            return
        if self.server.enforce_owner and record["owner"]["accountId"] != account["id"]:
            self._send_json(403, {"error": "forbidden"})
            return
        self._send_json(200, {"record": record})

    def log_message(self, *_args):
        pass
