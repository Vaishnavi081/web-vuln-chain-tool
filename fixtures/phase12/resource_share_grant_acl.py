"""Loopback-only application with an explicit document-sharing operation."""

from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit


class ResourceShareGrantServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, enforce_share_grants: bool = True):
        self.accounts: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.documents: dict[str, dict] = {}
        self.grants: dict[str, dict] = {}
        self.next_account = 1
        self.next_document = 1
        self.next_grant = 1
        self.enforce_share_grants = enforce_share_grants
        super().__init__(server_address, ResourceShareGrantHandler)


class ResourceShareGrantHandler(BaseHTTPRequestHandler):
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
            if account is None:
                self._send_json(401, {"error": "session required"})
                return
            if not isinstance(title, str) or not title:
                self._send_json(400, {"error": "document title required"})
                return
            document = {
                "id": f"D-{self.server.next_document:06d}",
                "title": title,
                "created_by": {"id": account["id"]},
            }
            self.server.next_document += 1
            self.server.documents[document["id"]] = document
            self._send_json(201, {"document": document})
            return

        if route == "/api/shares":
            grantor = self._account()
            document_id = body.get("document_id")
            account_id = body.get("account_id")
            permission = body.get("permission")
            document = self.server.documents.get(document_id)
            if grantor is None:
                self._send_json(401, {"error": "session required"})
                return
            if document is None or document["created_by"]["id"] != grantor["id"]:
                self._send_json(403, {"error": "document creator required"})
                return
            if (not isinstance(account_id, str)
                    or not any(item["id"] == account_id for item in self.server.accounts.values())
                    or permission != "read"):
                self._send_json(400, {"error": "known account and read permission required"})
                return
            grant_id = f"G-{self.server.next_grant:05d}"
            self.server.next_grant += 1
            self.server.grants[grant_id] = {
                "document_id": document_id,
                "account_id": account_id,
                "grantor_id": grantor["id"],
                "permission": permission,
                "active": True,
            }
            self._send_json(201, {"share": {"id": grant_id, "state": "active"}})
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
        is_creator = account["id"] == document["created_by"]["id"]
        active_read_grants = [
            grant
            for grant in self.server.grants.values()
            if grant["document_id"] == document_id
            and grant["permission"] == "read"
            and grant["active"]
        ]
        has_active_grant = any(
            grant["account_id"] == account["id"] for grant in active_read_grants
        )
        if not self.server.enforce_share_grants and active_read_grants:
            has_active_grant = True
        if not is_creator and not has_active_grant:
            self._send_json(403, {"error": "document is not shared with this account"})
            return
        self._send_json(200, {"document": document})

    def log_message(self, *_args) -> None:
        pass
