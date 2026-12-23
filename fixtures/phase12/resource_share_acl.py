"""Loopback-only document-sharing fixture with per-resource access grants.

The application authorizes a document's creator and explicitly shared users.
An authenticated user outside that grant set receives 403. Anonymous access
receives 401. This policy is intentionally independent from the workspace
membership fixture.
"""

from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit


class ResourceShareACLServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address):
        self.accounts: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.documents: dict[str, dict] = {}
        self.next_account = 1
        self.next_document = 1
        super().__init__(server_address, ResourceShareACLHandler)


class ResourceShareACLHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, value: dict) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 16_384)
            value = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def _account(self) -> dict | None:
        authorization = self.headers.get("Authorization", "")
        token = authorization.removeprefix("Bearer ")
        return self.server.sessions.get(token)

    def do_POST(self) -> None:
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/accounts":
            handle = body.get("handle")
            passphrase = body.get("passphrase")
            if (not isinstance(handle, str) or not handle
                    or not isinstance(passphrase, str) or not passphrase
                    or handle in self.server.accounts):
                self._send_json(400, {"error": "unique account credentials required"})
                return
            account = {"id": f"U-{self.server.next_account:05d}", "passphrase": passphrase}
            self.server.next_account += 1
            self.server.accounts[handle] = account
            self._send_json(201, {"account": {"id": account["id"]}})
            return

        if route == "/sessions":
            account = self.server.accounts.get(body.get("handle"))
            if account is None or account["passphrase"] != body.get("passphrase"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(24)
            self.server.sessions[token] = account
            self._send_json(200, {"session": {
                "access_token": token,
                "user": {"id": account["id"]},
            }})
            return

        if route == "/api/documents":
            account = self._account()
            title = body.get("title")
            shared_with = body.get("shared_with", [])
            if account is None:
                self._send_json(401, {"error": "session required"})
                return
            if (not isinstance(title, str) or not title
                    or not isinstance(shared_with, list)
                    or not all(isinstance(item, str) for item in shared_with)):
                self._send_json(400, {"error": "title and account handles required"})
                return
            if any(handle not in self.server.accounts for handle in shared_with):
                self._send_json(400, {"error": "shared account not found"})
                return
            document = {
                "id": f"D-{self.server.next_document:06d}",
                "title": title,
                "created_by": {"id": account["id"]},
                "shared_with": sorted(
                    self.server.accounts[handle]["id"] for handle in shared_with
                ),
            }
            self.server.next_document += 1
            self.server.documents[document["id"]] = document
            self._send_json(201, {"document": document})
            return

        self._send_json(404, {"error": "route not found"})

    def do_GET(self) -> None:
        route = unquote(urlsplit(self.path).path)
        prefix = "/api/documents/"
        if not route.startswith(prefix):
            self._send_json(404, {"error": "route not found"})
            return
        document_id = route.removeprefix(prefix)
        account = self._account()
        if account is None:
            self._send_json(401, {"error": "session required"})
            return
        document = self.server.documents.get(document_id)
        if document is None:
            self._send_json(404, {"error": "document not found"})
            return
        allowed = (
            account["id"] == document["created_by"]["id"]
            or account["id"] in document["shared_with"]
        )
        if not allowed:
            self._send_json(403, {"error": "document is not shared with this account"})
            return
        self._send_json(200, {"document": document})

    def log_message(self, *_args) -> None:
        pass
