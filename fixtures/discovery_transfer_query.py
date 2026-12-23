"""Loopback-only unfamiliar-style app for profile-free discovery transfer."""

from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class ParcelRegistryServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address):
        self.accounts = {}
        self.sessions = {}
        self.parcels = {}
        super().__init__(server_address, ParcelRegistryHandler)


class ParcelRegistryHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        try:
            size = min(int(self.headers.get("Content-Length", "0")), 16384)
            value = json.loads(self.rfile.read(size) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def _principal(self):
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        return self.server.sessions.get(token)

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/v4/enrollment":
            alias, credential = body.get("alias"), body.get("credential")
            if (not isinstance(alias, str) or not isinstance(credential, str)
                    or alias in self.server.accounts):
                self._send_json(400, {"error": "invalid enrollment"})
                return
            principal = {"id": f"PR-{len(self.server.accounts) + 101}",
                         "alias": alias, "credential": credential}
            self.server.accounts[alias] = principal
            self._send_json(201, {"enrollment": {"accepted": True}})
            return
        if route == "/v4/access-context":
            principal = self.server.accounts.get(body.get("alias"))
            if principal is None or principal["credential"] != body.get("credential"):
                self._send_json(401, {"error": "access denied"})
                return
            token = secrets.token_urlsafe(18)
            self.server.sessions[token] = principal
            self._send_json(200, {"session": {
                "access_token": token,
                "subject": {"id": principal["id"]},
            }})
            return
        if route == "/v4/parcel-registry":
            principal = self._principal()
            if principal is None:
                self._send_json(401, {"error": "access context required"})
                return
            ref = f"DSP-{secrets.token_hex(4).upper()}"
            parcel = {"manifest": {"ref": ref, "label": body.get("label", "")},
                      "submittedBy": principal["id"]}
            self.server.parcels[ref] = parcel
            self._send_json(201, parcel)
            return
        self._send_json(404, {"error": "route not found"})

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path != "/v4/parcel-inspector":
            self._send_json(404, {"error": "route not found"})
            return
        principal = self._principal()
        if principal is None:
            self._send_json(401, {"error": "access context required"})
            return
        ref = parse_qs(parsed.query, keep_blank_values=True).get("manifestRef", [None])[0]
        parcel = self.server.parcels.get(ref)
        if parcel is None:
            self._send_json(404, {"error": "manifest unavailable"})
            return
        # This transfer fixture deliberately returns an owner-created object
        # to any authenticated reader. Policy intent is not exposed to analysis.
        self._send_json(200, parcel)

    def log_message(self, *_args):
        pass
