import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from ruamel.yaml import YAML

import cpa_upstream_cleanup as cleanup


class UpstreamCleanupTests(unittest.TestCase):
    def test_explicit_empty_v8_and_mixed_layout(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source.yaml"
            for body in ["config-version: 8\n", "config-version: 8\naccess: {api-keys: []}",
                         "config-version: 8\napi-keys: {}\ncodex-api-key: []"]:
                source.write_text(body, encoding="utf-8")
                with self.assertRaises(cleanup.CleanupError):
                    cleanup.read_source(source)
            source.write_text("config-version: 8\napi-keys: {}", encoding="utf-8")
            self.assertEqual(cleanup.read_source(source)["api-keys"], {})

    def test_file_aliases_and_conflicts(self):
        rows = [{"source": "file", "id": "virtual-a", "path": "/auth/main.json"},
                {"source": "file", "id": "virtual-b", "path": "/auth/main.json"}]
        class Client:
            def request(self, _method, _route):
                return json.dumps({"files": rows, "total": len(rows), "page": 1,
                                   "page_size": 500, "has_more": False}).encode(), None
        self.assertEqual(cleanup.credential_files(Client()),
                         {"main.json": ("/auth/main.json", None, None)})
        rows.append({"source": "memory", "id": "main.json"})
        with self.assertRaises(cleanup.CleanupError):
            cleanup.credential_files(Client())
        rows[-1] = {"source": "file", "id": "other", "path": "/other/main.json"}
        with self.assertRaises(cleanup.CleanupError):
            cleanup.credential_files(Client())
        rows[:] = [{"source": "file", "id": "runtime", "path": "/auth/runtime.json",
                    "runtime_only": True}]
        with self.assertRaisesRegex(cleanup.CleanupError, "运行时文件账号"):
            cleanup.credential_files(Client())

    def test_credential_pagination_must_be_complete_and_stable(self):
        class Client:
            def __init__(self):
                self.calls = 0

            def request(self, _method, _route):
                self.calls += 1
                offset = (self.calls - 1) * 500
                page = [{"source": "file", "id": f"account-{i}", "path": f"/auth/{i}.json"}
                        for i in range(offset, offset + (500 if self.calls == 1 else 1))]
                return json.dumps({"files": page, "total": 501, "page": self.calls,
                                   "page_size": 500, "has_more": self.calls == 1}).encode(), None
        client = Client()
        self.assertEqual(len(cleanup.credential_files(client)), 501)
        self.assertEqual(client.calls, 2)
        class Truncated:
            def request(self, _method, _route):
                return json.dumps({"files": [], "total": 0, "page": 1}).encode(), None
        with self.assertRaisesRegex(cleanup.CleanupError, "分页列表格式异常"):
            cleanup.credential_files(Truncated())

    def test_unreadable_source_and_retained_file_reference(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source.yaml"
            doc = {"oauth": {"auth-dir": "missing"}, "plugins": {"credential-file": "data/keep.json"}}
            with self.assertRaises(cleanup.CleanupError):
                cleanup._declared_names(doc, path, None, False)
            self.assertEqual(cleanup._declared_names(doc, path, None, True), {"keep.json"})

    def test_provider_keys_and_keyless_compatibility_groups(self):
        a = {"api-key": "synthetic-a", "weight": 5}
        b = {"api-key": "synthetic-b"}
        shared = {"name": "keep", "base-url": "https://test.invalid/path", "keys": [a, b]}
        keyless = {"name": "keyless", "base-url": "https://test.invalid/other", "keys": []}
        source = {"openai-compatibility": [{**shared, "keys": [a]}, keyless]}
        target = {"openai-compatibility": [shared, {**keyless, "name": "extra"}, keyless],
                  "claude": [{"name": "target-only", "keys": [a]}]}
        self.assertEqual(cleanup.prune_providers(source, target), (source, 3))
        self.assertEqual(cleanup.prune_providers({}, target), ({}, 5))
        duplicate = {"openai-compatibility": [shared, {**shared, "priority": 5}]}
        with self.assertRaises(cleanup.CleanupError):
            cleanup.prune_providers(source, duplicate)

    @unittest.skipUnless(os.environ.get("CPA_QA_BINARY"), "set CPA_QA_BINARY to an official V8 executable")
    def test_running_cpa_preview_apply_verify_retry(self):
        binary = Path(os.environ["CPA_QA_BINARY"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            auth = root / "target-auth"
            auth.mkdir()
            source_auth = root / "source-auth"
            source_auth.mkdir()
            for file in ["keep.json", "remove1.json", "remove2.json"]:
                (auth / file).write_text(json.dumps({"type": "codex", "email": file + "@example.invalid",
                                                     "disabled": True}), encoding="utf-8")
            (source_auth / "keep.json").write_bytes((auth / "keep.json").read_bytes())
            keep = {"name": "keep", "base-url": "http://127.0.0.1:1/synthetic",
                    "keys": [{"api-key": "synthetic-keep", "weight": 5}]}
            extra = {"name": "extra", "keys": [{"api-key": "synthetic-drop"}]}
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            secret = secrets.token_urlsafe(24)
            target = {"config-version": 8, "server": {"host": "127.0.0.1", "port": port},
                      "management": {"secret-key": secret, "disable-control-panel": True},
                      "access": {"api-keys": ["synthetic-consumer"]},
                      "oauth": {"auth-dir": str(auth)},
                      "api-keys": {"claude": [extra], "openai-compatibility": [
                          {**keep, "keys": [*keep["keys"], {"api-key": "synthetic-extra"}]}]}}
            source = {"config-version": 8, "api-keys": {"openai-compatibility": [keep]},
                      "oauth": {"auth-dir": str(source_auth)}}
            target_path = root / "target.yaml"
            source_path = root / "source.yaml"
            def dump(value, path):
                with path.open("w", encoding="utf-8") as f:
                    YAML().dump(value, f)
            dump(target, target_path)
            dump(source, source_path)
            server = subprocess.Popen([str(binary), "-config", str(target_path)], cwd=root,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            try:
                address = f"http://127.0.0.1:{port}"
                client = cleanup.Management(address, secret)
                for _ in range(100):
                    try:
                        plan = cleanup.preview(client, source_path)
                        if len(plan.files) == 2:
                            break
                    except cleanup.CleanupError:
                        pass
                    if server.poll() is not None:
                        self.fail(f"isolated QA process exited {server.returncode}")
                    time.sleep(.1)
                plan = cleanup.preview(client, source_path)
                self.assertEqual((plan.api_count, len(plan.files)), (2, 2))
                with self.assertRaisesRegex(cleanup.CleanupError, "独立源目录"):
                    cleanup.preview(client, source_path, auth_dir=auth)
                old_plan = plan
                original_source = source_path.read_bytes()
                source_path.write_bytes(original_source + b"\n# changed after preview\n")
                with self.assertRaisesRegex(cleanup.CleanupError, "已变化"):
                    cleanup.apply(client, source_path, old_plan)
                source_path.write_bytes(original_source)
                plan = cleanup.preview(client, source_path)
                with self.assertRaisesRegex(cleanup.CleanupError, "HTTP 412"):
                    client.request("PUT", "/config/api-keys", value=plan.providers, etag='"stale"')
                before = cleanup._document(client.request("GET", "/config.yaml")[0])
                real_request = client.request
                interrupted = False
                def fail_second_delete(method, route, **kwargs):
                    nonlocal interrupted
                    if method == "DELETE" and "remove2" in route and not interrupted:
                        interrupted = True
                        raise cleanup.CleanupError("simulated interrupted transport")
                    return real_request(method, route, **kwargs)
                client.request = fail_second_delete
                with self.assertRaisesRegex(cleanup.CleanupError, "simulated"):
                    cleanup.apply(client, source_path, plan)
                pending = cleanup.preview(client, source_path)
                self.assertEqual((pending.api_count, len(pending.files)), (0, 1))
                packaged = os.environ.get("CPA_QA_INJECTOR_BINARY")
                command = [packaged] if packaged else [sys.executable, "-I", str(Path(cleanup.__file__).with_name(
                    "cpa_account_injector.py"))]
                proc = subprocess.run([*command, "prune-upstreams", "--url", address, "--config",
                    str(source_path), "--apply"], capture_output=True, env={**os.environ,
                    "CPA_MANAGEMENT_KEY": secret}, timeout=45)
                self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
                client.request = Mock(wraps=real_request)
                plan = cleanup.preview(client, source_path)
                cleanup.apply(client, source_path, plan)
                self.assertTrue(all(call.args[0] == "GET" for call in client.request.call_args_list))
                after = cleanup._document(real_request("GET", "/config.yaml")[0])
                self.assertEqual(after.pop("api-keys"), source["api-keys"])
                before.pop("api-keys")
                self.assertEqual(before, after)
                self.assertEqual([p.name for p in auth.glob("*.json")], ["keep.json"])
                self.assertEqual((auth / "keep.json").read_bytes(), (source_auth / "keep.json").read_bytes())
                # Exercise the Tk button against the same running server after the CLI round trip.
                real_request("PUT", "/config/api-keys", value={**source["api-keys"], "claude": [extra]},
                             etag=client.request("GET", "/config.yaml")[1])
                import tkinter as tk
                import cpa_gui
                root_ui = tk.Tk()
                root_ui.withdraw()
                try:
                    with (patch.object(cpa_gui.GenerateTab, "_refresh_inventory_hosts"),
                          patch("tkinter.filedialog.askopenfilename", return_value=str(source_path)),
                          patch("tkinter.filedialog.askdirectory", return_value=str(source_auth)),
                          patch("tkinter.simpledialog.askstring", return_value=address),
                          patch("tkinter.messagebox.askyesnocancel", return_value=False),
                          patch("tkinter.messagebox.askyesno", return_value=True),
                          patch("tkinter.messagebox.showerror") as errors,
                          patch.dict(os.environ, {"CPA_MANAGEMENT_KEY": secret})):
                        tab = cpa_gui.GenerateTab(root_ui, Mock())
                        tab.cleanup_btn.invoke()
                        deadline = time.monotonic() + 12
                        while tab.cleanup_btn.instate(["disabled"]) and time.monotonic() < deadline:
                            root_ui.update()
                            time.sleep(.02)
                        errors.assert_not_called()
                        self.assertIn("已回读验证", tab.log.get("1.0", "end"))
                        self.assertEqual(cleanup.preview(client, source_path).api_count, 0)
                finally:
                    root_ui.destroy()
            finally:
                server.terminate()
                server.wait(timeout=10)
