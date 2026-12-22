"""Profile-driven local JWT fixture with configurable routes and claim shapes."""

import base64
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def _encode_segment(value):
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_segment(value):
    padding = "=" * (-len(value) % 4)
    return json.loads(base64.urlsafe_b64decode(value + padding))


def _path_value(document, path):
    value = document
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _set_path(document, path, value):
    parts = path.split(".")
    current = document
    for part in parts[:-1]:
        current = current.setdefault(part, {})
    current[parts[-1]] = value


class ProfileJWTServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address, contract, *, accept_unsigned):
        self.contract = contract
        self.accept_unsigned = accept_unsigned
        self.login_values = dict(contract["login_field_values"])
        self.secret = b"fixture-only-signing-key"
        super().__init__(server_address, ProfileJWTHandler)

    def signed_token(self):
        header = {"alg": "HS256", "typ": "JWT"}
        claims = self.contract["ordinary_claims"]
        signing_input = f"{_encode_segment(header)}.{_encode_segment(claims)}"
        signature = hmac.new(self.secret, signing_input.encode(), hashlib.sha256).digest()
        encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
        return f"{signing_input}.{encoded_signature}"


class ProfileJWTHandler(BaseHTTPRequestHandler):
    def _respond(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = min(int(self.headers.get("Content-Length", "0")), 65536)
        try:
            value = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def _candidate_claims(self):
        authorization = self.headers.get(
            self.server.contract["jwt_workflow"]["auth_header"], "",
        )
        prefix = self.server.contract["jwt_workflow"]["auth_prefix"]
        token = authorization.removeprefix(prefix)
        try:
            header_text, claims_text, signature = token.split(".")
            header = _decode_segment(header_text)
            claims = _decode_segment(claims_text)
        except (ValueError, TypeError, json.JSONDecodeError):
            return None
        if header.get("alg") == "none":
            if not self.server.accept_unsigned or signature:
                return None
            return claims
        signing_input = f"{header_text}.{claims_text}".encode()
        expected = base64.urlsafe_b64encode(
            hmac.new(self.server.secret, signing_input, hashlib.sha256).digest(),
        ).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(signature, expected):
            return None
        return claims

    def do_POST(self):
        contract = self.server.contract
        if urlsplit(self.path).path != contract["login_path"]:
            self._respond(404, {"error": "route unavailable"})
            return
        if self._body() != self.server.login_values:
            self._respond(401, {"error": "credentials rejected"})
            return
        response = {}
        _set_path(response, contract["jwt_workflow"]["token_path"],
                  self.server.signed_token())
        self._respond(200, response)

    def do_GET(self):
        contract = self.server.contract
        if urlsplit(self.path).path != contract["protected_path"]:
            self._respond(404, {"error": "route unavailable"})
            return
        claims = self._candidate_claims()
        if claims is None:
            self._respond(401, {"error": "session rejected"})
            return
        workflow = contract["jwt_workflow"]
        confirmation = workflow["confirmation"]["json_equals"]
        if any(_path_value(claims, path) != value
               for path, value in confirmation.items()):
            self._respond(403, {"error": "privileged access required"})
            return
        self._respond(200, contract["privileged_effect"])

    def log_message(self, *_args):
        pass
