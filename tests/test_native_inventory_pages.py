"""Exercise native Windows accessibility pagination in a dedicated local Chrome process."""
import json
import hashlib
from contextlib import ExitStack
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from uuid import uuid4

import browser_inventory


@unittest.skipUnless(os.name == "nt", "requires Windows Chrome UI Automation")
class NativeInventoryPageTests(unittest.TestCase):
    def test_two_windows_match_only_the_verified_account(self):
        from playwright.sync_api import sync_playwright

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                identity = "github_102" if "second" in self.headers.get("User-Agent", "") else "github_101"
                model = "gpt-second" if identity.endswith("102") else "gpt-first"
                html = (f"<p>{identity}</p><table><tr><th>Model Name</th><th>Supported endpoint types</th></tr>"
                        f"<tr><td>{model}</td><td>openai</td></tr></table>").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/pricing"
        helper = Path(browser_inventory.__file__).with_name("chrome_current_inventory.ps1")
        with sync_playwright() as pw, ExitStack() as stack:
            for agent in ("first", "second"):
                profile = stack.enter_context(tempfile.TemporaryDirectory())
                context = pw.chromium.launch_persistent_context(profile, executable_path=browser_inventory._chrome(),
                    headless=False, chromium_sandbox=True, user_agent=agent, args=["--force-renderer-accessibility"])
                stack.callback(context.close)
                page = context.pages[0]
                page.goto(url)
                page.get_by_text("gpt-" + agent, exact=True).wait_for()
            for user_id, expected in (("github_101","gpt-first"), ("github_102","gpt-second"), ("github_103",None)):
                digest = hashlib.sha256(user_id.encode()).hexdigest()[:12]
                process = subprocess.run(["pwsh", "-NoProfile", "-File", str(helper), "-Url", url, "-VisibleOnly",
                                          "-ExpectedSiteUserFingerprint", digest], capture_output=True, timeout=20)
                result = json.loads(process.stdout.decode("utf-8-sig"))
                if expected:
                    self.assertTrue(result.get("ok"), result.get("stage"))
                    self.assertEqual(result["models"], [expected])
                    self.assertEqual(result["site_user_fingerprint"], digest)
                else:
                    self.assertEqual(result["stage"], "site_identity_unverified")
                    self.assertNotEqual(process.returncode, 0)

    def test_complete_pagination_and_rejected_partial_lists(self):
        from playwright.sync_api import sync_playwright

        title = "cpa-page-regression-" + uuid4().hex
        steps = []

        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path.startswith("/read/"):
                    steps.append(self.path)
                    self.send_response(204)
                    self.end_headers()
                    return
                if self.path == "/foreign":
                    steps.append(self.path)
                    html = "<p>gpt-foreign</p>"
                elif self.path == "/pricing":
                    html = """
<p id=model></p><nav id=nav></nav>
<script>
const mode = location.hash.slice(1);
let index = 1;
function render() {
  const value = mode === 'repeat' && index === 3 ? 1 : index;
  model.textContent = 'gpt-common qwen-page-' + value;
  nav.replaceChildren();
  let button = document.createElement('button');
  button.textContent = mode === 'numeric' ? ('Page ' + (index + 1)) : 'Next';
  if (index >= 4) button.disabled = true;
  else button.onclick = () => {
    index++;
    if (mode === 'login' && index === 3) {
      document.body.innerHTML = '<input type=password><button>Log in</button><p>gpt-decoy</p>';
      fetch('/read/login/3');
    } else if (mode === 'foreign' && index === 3) {
      location.href = FOREIGN;
    } else if (mode !== 'stuck') render();
  };
  nav.append(button);
  fetch('/read/' + mode + '/' + index);
}
render();
</script>""".replace("FOREIGN", json.dumps(f"http://localhost:{self.server.server_port}/foreign"))
                else:
                    self.send_error(404)
                    return
                body = (f"<html><title>{title}</title><body>{html}</body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        helper = Path(browser_inventory.__file__).with_name("chrome_current_inventory.ps1")
        expected = ["gpt-common", "qwen-page-1", "qwen-page-2", "qwen-page-3", "qwen-page-4"]
        with sync_playwright() as pw, tempfile.TemporaryDirectory() as profile:
            context = pw.chromium.launch_persistent_context(
                profile, executable_path=browser_inventory._chrome(), headless=False,
                args=["--force-renderer-accessibility"], chromium_sandbox=True)
            try:
                page = context.pages[0]
                for mode in ("next", "numeric", "repeat", "foreign", "login", "stuck"):
                    with self.subTest(mode=mode):
                        target = origin + "/pricing#" + mode
                        page.goto("about:blank")
                        page.goto(target)
                        page.bring_to_front()
                        proc = subprocess.run(
                            ["pwsh", "-NoProfile", "-File", str(helper), "-Url", target,
                             "-WindowTitle", title, "-HostName", "127.0.0.1", "-TimeoutSec", "8"],
                            capture_output=True, text=True, encoding="utf8", timeout=25)
                        payload = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
                        names = payload[-1].get("models", []) if payload else []
                        if mode in ("next", "numeric"):
                            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
                            self.assertEqual(names, expected)
                            self.assertIn(f"/read/{mode}/4", steps)
                        else:
                            self.assertEqual(proc.returncode, 6, (proc.stdout, proc.stderr))
                            self.assertFalse(names)
                            if mode == "foreign":
                                self.assertIn("/foreign", steps)
                            elif mode != "stuck":
                                self.assertIn(f"/read/{mode}/3", steps)
            finally:
                context.close()
