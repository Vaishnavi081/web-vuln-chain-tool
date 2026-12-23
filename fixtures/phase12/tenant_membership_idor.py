"""Loopback-only tenant-membership fixture for Phase 12 generalization.

Authorization is based on active workspace memberships. The vulnerable mode
checks only that a principal has some active membership; it omits the required
comparison between that membership and the resource workspace. The negative
control enforces that relationship. Neither mode authorizes by object-owner ID.
"""

from html import escape
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


WORKSPACE_ASSIGNMENTS = ("quartz", "indigo", "saffron")


class TenantMembershipIdorServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, *, enforce_workspace_membership=False):
        self.principals = {}
        self.sessions = {}
        self.records = {}
        self.next_principal = 1
        self.next_record = 1
        self.enforce_workspace_membership = enforce_workspace_membership
        super().__init__(server_address, TenantMembershipIdorHandler)


class TenantMembershipIdorHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body):
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _read_json(self):
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 65536)
            value = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def _principal(self):
        token = self.headers.get("Authorization", "").removeprefix("Session ")
        return self.server.sessions.get(token)

    def _page(self, title, action, fields):
        inputs = "".join(
            f'<label>{escape(label)} <input name="{escape(name)}"></label>'
            for name, label in fields
        )
        return ("<!doctype html><html><head><title>Workspace records</title></head>"
                f"<body><h1>{escape(title)}</h1><form method=post action=\"{escape(action)}\">"
                f"{inputs}<button>Submit</button></form></body></html>")

    def do_GET(self):
        route = urlsplit(self.path).path
        if route == "/":
            self._send_html(
                "<!doctype html><html><head><title>Workspace records</title></head><body>"
                "<h1>Workspace records</h1>"
                '<a href="/members">Create a member</a>'
                '<a href="/auth/tokens">Create a session</a>'
                '<a href="/workspaces/records">Create a record</a>'
                '<a href="/vault/records/sample">Read a record</a>'
                "</body></html>"
            )
            return
        if route == "/members":
            self._send_html(self._page("Create a member", route, (
                ("handle", "Member handle"), ("passphrase", "Passphrase"),
            )))
            return
        if route == "/auth/tokens":
            self._send_html(self._page("Create a session", route, (
                ("handle", "Member handle"), ("passphrase", "Passphrase"),
            )))
            return
        if route == "/workspaces/records":
            self._send_html(self._page("Create a record", route, (("caption", "Caption"),)))
            return
        prefix = "/vault/records/"
        if not route.startswith(prefix):
            self._send_json(404, {"error": "route not found"})
            return
        principal = self._principal()
        if principal is None:
            self._send_json(401, {"error": "session required"})
            return
        record = self.server.records.get(route[len(prefix):])
        if record is None:
            self._send_json(404, {"error": "record not found"})
            return
        memberships = {
            membership["workspace"] for membership in principal["memberships"]
            if membership.get("state") == "active"
        }
        # Vulnerable policy: membership is checked, but its scope is not tied
        # to the record. The control mode applies the missing relationship.
        allowed = bool(memberships)
        if self.server.enforce_workspace_membership:
            allowed = record["workspace"] in memberships
        if not allowed:
            self._send_json(403, {"error": "workspace membership required"})
            return
        self._send_json(200, {"record": record})

    def do_POST(self):
        route = urlsplit(self.path).path
        body = self._read_json()
        if route == "/members":
            handle, passphrase = body.get("handle"), body.get("passphrase")
            if (not isinstance(handle, str) or not isinstance(passphrase, str)
                    or handle in self.server.principals):
                self._send_json(400, {"error": "unique handle and passphrase required"})
                return
            index = self.server.next_principal - 1
            workspace = WORKSPACE_ASSIGNMENTS[index]
            principal = {
                "key": f"P-{self.server.next_principal}",
                "handle": handle,
                "passphrase": passphrase,
                "memberships": [{"workspace": workspace, "state": "active"}],
            }
            self.server.next_principal += 1
            self.server.principals[handle] = principal
            self._send_json(201, {"member": {"key": principal["key"]}})
            return
        if route == "/auth/tokens":
            principal = self.server.principals.get(body.get("handle"))
            if not principal or principal["passphrase"] != body.get("passphrase"):
                self._send_json(401, {"error": "invalid credentials"})
                return
            token = secrets.token_urlsafe(20)
            self.server.sessions[token] = principal
            self._send_json(200, {"session": {
                "credentials": {"token": token},
                "subject": {"key": principal["key"], "kind": "standard"},
            }})
            return
        if route == "/workspaces/records":
            principal = self._principal()
            if principal is None:
                self._send_json(401, {"error": "session required"})
                return
            memberships = [item for item in principal["memberships"]
                            if item.get("state") == "active"]
            if not memberships or not isinstance(body.get("caption"), str):
                self._send_json(403, {"error": "active workspace membership and caption required"})
                return
            record = {
                "key": f"R-{self.server.next_record}",
                "caption": body["caption"],
                "workspace": memberships[0]["workspace"],
                "audit": {"createdBy": {"subject": principal["key"]}},
            }
            self.server.next_record += 1
            self.server.records[record["key"]] = record
            self._send_json(201, {"record": record})
            return
        self._send_json(404, {"error": "route not found"})

    def log_message(self, *_args):
        pass
