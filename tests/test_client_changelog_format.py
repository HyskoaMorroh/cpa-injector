"""Keep Markdown examples distinct from HTML download/error responses."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import client_contracts as clients


class ChangelogFormatTests(unittest.TestCase):
    def error(self, text, alias='claude_changelog'):
        return clients._extraction_error(alias, text, clients._extract_file(alias, text))

    def test_versioned_markdown_accepts_inline_html_example(self):
        text = '# Changelog\n\n## 2.1.314\n- Fixed a line break after `<head>`.\n'
        self.assertIsNone(self.error(text))
        self.assertEqual(clients._version('claude_changelog', text), '2.1.314')

    def test_html_example_variants_are_data_only_in_explicit_changelog(self):
        for token in ('<html>', '<head>', '<body>', '<!DOCTYPE html>'):
            with self.subTest(token=token):
                self.assertIsNone(self.error('# Changelog\n## 2.1.314\n- Example `' + token + '`.\n'))

    def test_markdown_bom_and_crlf_are_supported(self):
        self.assertIsNone(self.error('\ufeff\n# Changelog\r\n## 2.1.314\r\n- Example `<body>`.\r\n'))

    def test_true_html_cannot_pass_by_embedding_markdown_headings(self):
        for prefix in ('<!DOCTYPE html>', '<html>', '<head>', '<body>', '\ufeff <HTML>'):
            with self.subTest(prefix=prefix):
                self.assertEqual(self.error(prefix + '\n# Changelog\n## 2.1.314\n</html>'),
                                 'HTML response is not a supported source file')

    def test_error_page_missing_version_or_non_changelog_title_stay_invalid(self):
        for text in ('<html>404 Not Found</html>', '# Changelog\nNo version `<head>`',
                     '# Other page\n## 2.1.314\n<body>', 'failure\n## 2.1.314\n<head>'):
            with self.subTest(text=text[:20]):
                self.assertIsNotNone(self.error(text))

    def test_other_registered_source_html_rejection_is_unchanged(self):
        self.assertEqual(self.error('# Changelog\n## 2.1.314\n<head>\npackage executor\nfunc CodexRequest() {}',
                                    'cpa_codex_request'), 'HTML response is not a supported source file')

    def test_existing_version_only_markdown_does_not_regress(self):
        self.assertIsNone(self.error('## 2.2.0\n- Changelog without model mentions.\n'))


if __name__ == '__main__':
    unittest.main()
