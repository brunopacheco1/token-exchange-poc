"""Unit tests: TLS cannot be switched off by configuration."""

import os
import subprocess
import sys
import unittest
from unittest import mock

from tls import https_env


class HttpsOnly(unittest.TestCase):
    def test_https_env(self):
        with mock.patch.dict(os.environ, {"X": "https://kc-a"}):
            self.assertEqual(https_env("X"), "https://kc-a")
        self.assertEqual(https_env("NOT_SET", "https://authority"), "https://authority")
        for bad in ("http://kc-a", "kc-a", "", "HTTP://kc-a"):
            with self.subTest(bad), mock.patch.dict(os.environ, {"X": bad}), self.assertRaises(SystemExit):
                https_env("X")
        with self.assertRaises(SystemExit):
            https_env("NOT_SET")

    def test_no_service_starts_with_an_http_address(self):
        addresses = {
            "app.py": ["SELF_ISSUER", "EGRESS_URL", "GATEWAY_URL"],
            "egress.py": ["SELF_ISSUER"],
            "gateway.py": ["SELF_ISSUER", "SELF_URL", "UPSTREAM"],
            "trust_sync.py": ["LOCAL_KC_URL"],
            "entity.py": ["SELF_ISSUER", "AUTHORITY_ID", "SELF_GATEWAY_URL", "IDP_URL"],
            "authority.py": ["AUTHORITY_ID", "AUTHORITY_ADMIN_URL"],
        }
        others = dict.fromkeys(("SELF_PARTICIPANT", "APP_CLIENT_ID", "APP_SECRET", "EGRESS_CLIENT_ID", "EGRESS_SECRET",
                                "GATEWAY_CLIENT_ID", "GATEWAY_SECRET", "TRUST_SYNC_SECRET", "LOCAL_REALM",
                                "AUTHORITY_ADMIN_PASSWORD"), "x")
        for script, names in addresses.items():
            for name in names:
                with self.subTest(script=script, name=name):
                    env = {**os.environ, **others, **{n: "https://x" for n in names}, name: "http://x"}
                    r = subprocess.run([sys.executable, script], env=env, capture_output=True, text=True, timeout=20)
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn(f"{name} must be an https address", r.stderr)


if __name__ == "__main__":
    unittest.main()
