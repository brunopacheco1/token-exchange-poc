"""service: dummy business API of one participant (service-a, service-b, ...).

Trusts the identity headers set by its participant's gateway. It is only
reachable on the internal network shared with that gateway (test T2).
It echoes what it received, so the tests can check the claims (test T6).
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = {
            "service": os.environ["SERVICE_NAME"],
            "path": self.path,
            "user": self.headers.get("X-User"),
            "home_participant": self.headers.get("X-Home-Participant"),
            "trust_mode": self.headers.get("X-Trust-Mode"),
            "roles": [r for r in (self.headers.get("X-Roles") or "").split(",") if r],
            "local_user": self.headers.get("X-Local-User"),
        }
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print(f"[{os.environ['SERVICE_NAME']}] {fmt % args}", flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
