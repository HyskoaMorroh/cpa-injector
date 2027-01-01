import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import sub2api_detection as detect


SETTINGS = {"code": 0, "message": "success", "data": {
    "site_name": "Demo", "backend_mode_enabled": False, "hide_ccs_import_button": True,
    "purchase_subscription_enabled": False, "registration_enabled": True, "purchase_subscription_url": "",
}}


class PublicDetectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cache = Path(temp.name)
        self.requests = []
        self.reply = (200, "application/json; charset=utf-8", json.dumps(SETTINGS).encode())
        outer = self

        class Public(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append((self.path, dict(self.headers)))
                status, mime, body = outer.reply
                self.send_response(status)
                self.send_header("Content-Type", mime)
                if status == 302:
                    self.send_header("Location", "/redirect-target")
                    self.send_header("Set-Cookie", "session=test")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Public)
        self.origin = "http://127.0.0.1:%d" % server.server_port
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True).start()

    def identify(self, origin=None, **kwargs):
        options = dict(enabled=True, allow_network=True, cache_dir=self.cache)
        options.update(kwargs)
        return detect.detect_sub2api(origin or self.origin, **options)

    def test_anonymous_public_get_and_offline_positive_in_new_process(self):
        self.assertTrue(self.identify())
        self.assertEqual(len(self.requests), 1)
        path, headers = self.requests[0]
        self.assertEqual(path, "/api/v1/settings/public")
        self.assertLessEqual({k.lower() for k in headers}, {"host", "accept", "accept-encoding"})
        command = ("import sys,sub2api_detection as s;"
                   "sys.exit(0 if s.detect_sub2api(sys.argv[1],enabled=True,cache_dir=sys.argv[2]) else 1)")
        subprocess.run([sys.executable, "-B", "-c", command, self.origin + "/", str(self.cache)],
                       cwd=Path(detect.__file__).parent, check=True, timeout=15)
        self.assertEqual(len(self.requests), 1)
        self.assertFalse(self.identify(deny_hosts=["127.0.0.1"]))
        self.assertFalse(self.identify(enabled=False))

    def test_rejects_redirect_html_403_wrong_envelope_and_lookalikes(self):
        for response in [(302, "application/json", b"{}"), (403, "application/json", b"{}"),
                         (200, "text/html", b"<html>Sub2API</html>"),
                         (200, "application/json", b'{"code":0,"message":"success","data":{"site_name":"Sub2API"}}'),
                         (200, "application/json", json.dumps(dict(SETTINGS, code=False)).encode()),
                         (200, "application/json", json.dumps(dict(SETTINGS, data=dict(
                             SETTINGS["data"], hide_ccs_import_button=1))).encode())]:
            with self.subTest(response=response[:2]):
                self.reply = response
                self.assertFalse(self.identify())
        self.assertEqual([path for path, _ in self.requests], ["/api/v1/settings/public"] * 6)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_disabled_denied_insecure_invalid_addresses_never_connect(self):
        with patch.object(detect, "_public_settings", side_effect=AssertionError("network")):
            self.assertFalse(self.identify(enabled=False))
            self.assertFalse(self.identify(allow_network=False))
            self.assertFalse(self.identify("https://sub.motomoto.lol"))
            self.assertFalse(self.identify(deny_hosts=["127.0.0.1"]))
            for origin in ("http://example.test", "file:///path", "https://user:p@example.test",
                           self.origin + "/v1", self.origin + "?a=b", self.origin + "#fragment",
                           "http://127.0.0.1:0", "https://example.test:99999"):
                self.assertFalse(self.identify(origin))
        self.assertEqual(detect._origin("https://EXAMPLE.test:443/"), "https://example.test")
        self.assertEqual(detect._origin("http://[::1]:81/"), "http://[::1]:81")

    def test_expired_or_corrupt_cache_returns_unknown_offline_and_rechecks_online(self):
        self.assertTrue(self.identify())
        file, = self.cache.iterdir()
        for invalid in ('{"broken":', json.dumps({"origin": self.origin, "confirmed_at": 1}),
                        json.dumps({"origin": "https://else.invalid", "confirmed_at": int(time.time())})):
            file.write_text(invalid, encoding="ascii")
            self.assertFalse(self.identify(allow_network=False))
            self.reply = (503, "application/json", b"{}")
            self.assertFalse(self.identify())
            self.assertEqual(file.read_text(encoding="ascii"), invalid)
        self.reply = (200, "application/json", json.dumps(SETTINGS).encode())
        self.assertTrue(self.identify())

    def test_parallel_origins_keep_separate_files(self):
        origins = ["https://example.test:%d" % n for n in range(8110, 8118)]
        with patch.object(detect, "_public_settings", return_value=True):
            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertTrue(all(pool.map(self.identify, origins + origins)))
        self.assertEqual(len(list(self.cache.iterdir())), len(origins))
        for origin in origins:
            self.assertTrue(self.identify(origin, allow_network=False))
        self.assertFalse(self.identify("https://example.test:8119", allow_network=False))
