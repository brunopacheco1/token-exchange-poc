"""app: the backend of one participant's application (app-a, app-b, ...).
Backend-for-Frontend: users talk only to this backend. Their tokens stay here,
on the server; the browser only holds a session cookie.

    POST /login             username, password      -> session cookie
    GET  /me                (session)               -> who is logged in, token issuer and audience
    GET  /<target>/<path>   (session)               -> calls a participant's service as the user

Where calls go:
  - target = this participant: the internal path of its own gateway (X-apps network),
    with the user's token.
  - target = another participant: this participant's egress, which gets a token for
    that target only and calls the target's gateway.

The user's token is aimed at this participant's egress and gateway only (aud).

Test-only shortcut: /login uses the password grant, so the tests need no browser.
A real app would use the authorization code flow (redirect to Keycloak).
"""

import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import jwt
import requests

SELF_PARTICIPANT = os.environ["SELF_PARTICIPANT"]
SELF_ISSUER = os.environ["SELF_ISSUER"]
TOKEN_ENDPOINT = f"{SELF_ISSUER}/protocol/openid-connect/token"
APP_CLIENT_ID = os.environ["APP_CLIENT_ID"]
APP_SECRET = os.environ["APP_SECRET"]
EGRESS_URL = os.environ["EGRESS_URL"]
GATEWAY_URL = os.environ["GATEWAY_URL"]
COOKIE = "session"

_sessions: dict[str, str] = {}  # session id -> user's access token. In memory: one instance only.
_lock = threading.Lock()


def login(username: str, password: str) -> str | None:
    r = requests.post(TOKEN_ENDPOINT, auth=(APP_CLIENT_ID, APP_SECRET), timeout=30, data={
        "grant_type": "password", "username": username, "password": password})
    if r.status_code != 200:
        return None
    sid = secrets.token_urlsafe(32)
    with _lock:
        _sessions[sid] = r.json()["access_token"]
    return sid


class Handler(BaseHTTPRequestHandler):
    def _token(self) -> str | None:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                with _lock:
                    return _sessions.get(value)
        return None

    def do_POST(self):
        if self.path != "/login":
            return self._send(404, {"error": "unknown route"})
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        sid = login(form.get("username", [""])[0], form.get("password", [""])[0])
        if sid is None:
            return self._send(401, {"error": "login failed"})
        self._send(200, {"status": "logged in"},
                   {"Set-Cookie": f"{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/"})

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"status": "up"})
        token = self._token()
        if token is None:
            return self._send(401, {"error": "not logged in"})
        if self.path == "/me":
            c = jwt.decode(token, options={"verify_signature": False})
            return self._send(200, {"user": c.get("preferred_username"), "iss": c.get("iss"), "aud": c.get("aud")})

        _, target, *rest = self.path.split("/", 2)
        path = "/" + (rest[0] if rest else "")
        if target == SELF_PARTICIPANT:
            url = f"{GATEWAY_URL}{path}"  # own service: internal path of the own gateway
        else:
            url = f"{EGRESS_URL}/{target}{path}"  # another participant: through the egress
        try:
            r = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=60)
        except requests.RequestException as e:
            return self._send(503, {"error": f"dependency unavailable: {e}"})
        try:
            body = r.json()
        except ValueError:
            body = {"error": r.text}
        self._send(r.status_code, body)

    def _send(self, status: int, body: dict, headers: dict | None = None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print(f"[{APP_CLIENT_ID}] {self.address_string()} {fmt % args}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
