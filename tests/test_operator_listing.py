import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import operator_listing


class TesseractDiscoveryTests(unittest.TestCase):
    def test_multiple_screenshot_pages_are_combined_with_ocr_and_sidecars(self):
        from PIL import Image

        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "runanytime.hxi.me" / "codex-api-key"
            directory.mkdir(parents=True)
            Image.new("RGB", (800, 800), "white").save(directory / "01-page.png")
            (directory / "01-page.txt").write_text("gpt-5.4-sol\n", encoding="utf-8")
            Image.new("RGB", (800, 800), "white").save(directory / "02-page.png")

            with patch.dict(os.environ, {"OPERATOR_LISTING_DIR": temp}, clear=False), \
                    patch("operator_listing._configure_tesseract"), \
                    patch("pytesseract.image_to_string",
                          return_value="gpt-5.6-sol\ngpt-5.5\nGPT-5.4-sol") as ocr:
                names = operator_listing.load_operator_listing("runanytime.hxi.me", "codex-api-key")

        self.assertEqual(names, ["gpt-5.4-sol", "gpt-5.6-sol", "gpt-5.5"])
        ocr.assert_called_once()

    def test_candidates_follow_windows_program_files_environment(self):
        install_root = os.path.join("Z:", "portable", "Program Files")
        with patch.dict(os.environ, {"ProgramFiles": install_root}, clear=False):
            with patch("operator_listing.shutil.which", return_value=None):
                candidates = operator_listing.tesseract_candidates()

        expected = Path(install_root) / "Tesseract-OCR" / "tesseract.exe"
        self.assertIn(expected, candidates)

    def test_candidates_include_a_tesseract_found_on_path(self):
        executable = os.path.join("Z:", "shared-tools", "tesseract.exe")
        with patch("operator_listing.shutil.which", side_effect=[executable, None]):
            candidates = operator_listing.tesseract_candidates()

        self.assertIn(Path(executable), candidates)


if __name__ == "__main__":
    unittest.main()
