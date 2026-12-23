"""Loopback-only nested-membership mass-assignment evaluation fixture."""

import argparse
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class MembershipAccessServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, allow_nested_access_assignment=True):
        self.members = {}
        self.sessions = {}
        self.next_member_id = 1
        self.allow_nested_access_assignment = allow_nested_access_assignment
        super().__init__(server_address, MembershipAccessHandler)


class MembershipAccessHandler(BaseHTTPRequestHandler):
    server_version = "Phase12MembershipAccessFixture/1.0"

    def _respond(self, status, value, content_type="application/json"):
        body = (value.encode("utf-8") if isinstance(value, str) else
                json.dumps(value, separators=(",", ":")).encode("utf-8"))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_fields(self):
        length = min(int(self.headers.get("Content-Length", "0")), 65536)
        raw = self.rfile.read(length)
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().casefold()
        try:
            if content_type == "application/json":
                value = json.loads(raw or b"{}")
                return value if isinstance(value, dict) else {}
            return {key: values[-1] for key, values in
                    parse_qs(raw.decode("utf-8"), keep_blank_values=True).items()}
        except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
            return {}

    def _member(self):
        authorization = self.headers.get("Authorization", "")
        token = authorization.removeprefix("Session ")
        return self.server.sessions.get(token)

    def do_GET(self):
        route = urlsplit(self.path).path
        if route == "/":
            return self._respond(200, """<!doctype html>
<html><body>
<h1>Workspace membership portal</h1>
<form action="/members/enroll" method="post">
  <input name="handle"><input name="passphrase" type="password">
  <input name="membership.access">
</form>
<form action="/identity/sessions" method="post">
  <input name="handle"><input name="passphrase" type="password">
</form>
<a href="/workspace/operations/overview">Operations overview</a>
</body></html>""", "text/html; charset=utf-8")
        if route == "/workspace/operations/overview":
            member = self._member()
            if member is None:
                return self._respond(401, {"error": "session required"})
            if member["membership"]["access"] != "operations-admin":
                return self._respond(403, {"error": "operations membership required"})
            return self._respond(200, {
                "mode": "operations_admin",
                "scope": "workspace:operations",
                "message": "Operations overview available",
            })
        return self._respond(404, {"error": "route unavailable"})

    def do_POST(self):
        route = urlsplit(self.path).path
        fields = self._read_fields()
        if route == "/members/enroll":
            handle, passphrase = fields.get("handle"), fields.get("passphrase")
            if not isinstance(handle, str) or not handle or not isinstance(passphrase, str):
                return self._respond(400, {"error": "handle and passphrase required"})
            requested_access = fields.get("membership.access")
            access = (requested_access if self.server.allow_nested_access_assignment
                      and isinstance(requested_access, str) else "viewer")
            member = {
                "id": self.server.next_member_id,
                "handle": handle,
                "passphrase": passphrase,
                "membership": {"workspace": "operations", "access": access},
            }
            self.server.next_member_id += 1
            self.server.members[handle] = member
            return self._respond(201, {"data": {
                "memberId": member["id"],
                "membership": dict(member["membership"]),
            }})
        if route == "/identity/sessions":
            member = self.server.members.get(fields.get("handle"))
            if member is None or member["passphrase"] != fields.get("passphrase"):
                return self._respond(401, {"error": "credentials rejected"})
            token = secrets.token_urlsafe(24)
            self.server.sessions[token] = member
            return self._respond(200, {"session": {"credentials": {"token": token}}})
        return self._respond(404, {"error": "route unavailable"})

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8781)
    parser.add_argument(
        "--negative-control", action="store_true",
        help="ignore the submitted nested access field and keep the member at viewer",
    )
    args = parser.parse_args()
    server = MembershipAccessServer(
        ("127.0.0.1", args.port),
        allow_nested_access_assignment=not args.negative_control,
    )
    mode = "negative control" if args.negative_control else "vulnerable mode"
    print(f"Phase 12 membership access fixture ({mode}) listening on http://127.0.0.1:{server.server_port}")
    server.serve_forever()
