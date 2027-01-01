import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import checkin_bridge as bridge
import cpa_gui


class PortableLocations(unittest.TestCase):
    def test_external_binding_optional_and_stale_path_does_not_hide_packaged_recipes(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"LOCALAPPDATA":folder}, clear=True):
            base = Path(folder)
            ref = base / "重命名的参考目录"
            ref.mkdir()
            (ref / "agentrouter-checkin.ps1").touch()
            with patch.object(bridge, "project_directory", return_value=base / "moved"), patch.object(Path,"home",return_value=base):
                packaged_sites = bridge.reference_sites(bridge.root())
                self.assertIn("anyrouter.top", packaged_sites)
                self.assertIn("agentrouter.org", packaged_sites)
                bridge.remember_directory("checkin", ref)
                self.assertEqual(bridge.root(), bridge.catalog_root())
                self.assertEqual(bridge.root(ref), ref)
                (ref/"agentrouter-checkin.ps1").unlink()
                self.assertEqual(bridge.reference_sites(bridge.root()), packaged_sites)

    def test_converter_arbitrary_name_and_launch_from_frozen_build(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"LOCALAPPDATA":folder}, clear=True):
            root = Path(folder)
            converter = root / "转换 目录"
            injector = root / "任意名称"
            converter.mkdir()
            injector.mkdir()
            (converter / "control_panel.pyw").touch()
            bridge.remember_directory("converter", converter)
            with patch.object(bridge,"project_directory",return_value=injector), \
                    patch.object(cpa_gui.core,"program_dir",return_value=str(injector)), \
                    patch.object(cpa_gui.sys, "frozen", True, create=True), \
                    patch.object(cpa_gui.shutil,"which",return_value="pythonw.exe"), \
                    patch.object(cpa_gui.subprocess,"Popen") as opened:
                self.assertEqual(bridge.converter_directory(), converter)
                cpa_gui.App._open_unified_panel(None)
                opened.assert_called_once_with(["pythonw.exe",str(converter/"control_panel.pyw"),"--injector-dir",str(injector)],
                                               cwd=converter)
