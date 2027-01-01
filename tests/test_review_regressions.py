"""Independent review reproductions; synthetic data and mocked networking only."""
import ast
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cpa_account_injector as core


class ReviewRegressions(unittest.TestCase):
    def test_catalog_cache_cannot_overwrite_source_even_in_preview(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source, accounts, output = base / "source.yaml", base / "accounts.txt", base / "out.yaml"
            source.write_text("port: 8317\n", encoding="utf-8")
            accounts.write_text("https://fixture.invalid,synthetic-placeholder,codex\n", encoding="utf-8")
            original = source.read_bytes()
            response = io.BytesIO(json.dumps({"codex-free": [{"id": "gpt-9.1"}]}).encode())
            response.status = 200
            with patch.object(core.urllib.request, "urlopen", return_value=response), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                try:
                    core.main(["--config", str(source), "--accounts", str(accounts), "--out", str(output),
                               "--catalog-cache", str(source), "--no-sites", "--no-contracts",
                               "--no-vendor-sources", "--dry-run"])
                except core.InjectorError:
                    pass
            self.assertEqual(source.read_bytes(), original,
                             "metadata cache replaced source config before preview completed")
            self.assertFalse(output.exists())

    def test_gui_must_not_promote_quoted_false_to_probe_consent(self):
        # Compile only this pure parser from the current GUI source, without
        # launching Tk or loading production GUI inputs.
        gui = Path(core.__file__).with_name("cpa_gui.py")
        tree = ast.parse(gui.read_text(encoding="utf-8"))
        function = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                        and n.name == "load_sites_file")
        namespace = {"os": os, "core": core}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(gui), "exec"), namespace)
        with tempfile.TemporaryDirectory() as temporary:
            declaration = Path(temporary) / "custom_models.yaml"
            declaration.write_text('global: {}\nsites:\n  - host: fixture.invalid\n    probe: "false"\n    sections: {}\n',
                                   encoding="utf-8")
            try:
                _, sites = namespace["load_sites_file"](str(declaration))
            except (ValueError, core.InjectorError):
                return  # Rejecting ambiguous consent is also correct.
            self.assertFalse(sites[0]["probe"], "GUI turned a false spelling into explicit probe authorization")


if __name__ == "__main__":
    unittest.main()
