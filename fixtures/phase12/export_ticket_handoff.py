"""Small local export-ticket application used for a benign value-flow test."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
from urllib.parse import urlsplit


class ExportTicketHandler(BaseHTTPRequestHandler):
    server: "ExportTicketServer"

    def log_message(self, format, *args):
        return

    def _send_json(self, status: int, value: dict) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if urlsplit(self.path).path != "/exports/prepare":
            self._send_json(404, {"error": "not_found"})
            return
        ticket = "dl-" + secrets.token_hex(8)
        self.server.tickets.add(ticket)
        self._send_json(202, {"handoff": {"ticket": ticket}})

    def do_GET(self):
        parts = urlsplit(self.path).path.split("/")
        if len(parts) != 4 or parts[1:3] != ["exports", "download"]:
            self._send_json(404, {"error": "not_found"})
            return
        if parts[3] not in self.server.tickets:
            self._send_json(404, {"error": "unknown_ticket"})
            return
        self._send_json(200, {"export": {"state": "ready"}})


class ExportTicketServer(HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address):
        self.tickets: set[str] = set()
        super().__init__(server_address, ExportTicketHandler)
