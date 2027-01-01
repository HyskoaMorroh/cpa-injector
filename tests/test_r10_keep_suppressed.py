"""--no-unsuppress 的含义是「已关闭的上游保持关闭」：被选中更新模型的站点也不例外。

此前这个开关与 --update-site（或声明 update: true）同用、且该站有 weight<=0 的条目时，计划里把条目重开了，
自检却按「保持停用」核对，以「保留字段 weight 被改动」拒绝写出。全部为合成数据，不发任何网络请求。
"""
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cpa_account_injector as core
import test_entry_rebuild_lossless as lossless

OLD_HOST = lossless.OLD_HOST
HEAD, STALE, MODELS = lossless.HEAD, lossless.STALE, lossless.MODELS


class KeepSuppressedOnSelectedSitesTests(lossless.Base):
    def paused(self, note=""):
        self.source(HEAD + "    weight: 0%s\n    headers:\n" % note + STALE + MODELS)

    def test_selected_site_stays_paused_and_its_models_are_still_updated(self):
        for selector in (("--update-site", OLD_HOST), ("--update-all",)):
            with self.subTest(selector=selector):
                self.paused(" # 2026-09-01 额度用完，先停")
                self.assertEqual(self.run_main("--no-unsuppress", *selector), 0)
                entry = self.old()
                self.assertEqual(entry["weight"], 0)
                self.assertNotIn("gpt-8.0-legacy", [model["name"] for model in entry["models"]], "模型照常按选中站点更新")
                self.assertIn("# 2026-09-01 额度用完，先停", self.output.read_text(encoding="utf-8"))
                unchanged, logged = self.rerun_on_own_output("--no-unsuppress", *selector)
                self.assertTrue(unchanged)
                self.assertFalse([line for line in logged if "更新既有条目" in line], logged)

    def test_site_declared_as_always_updated_stays_paused_too(self):
        self.paused()
        self.declare_site(update=True)
        self.assertEqual(self.run_main("--no-unsuppress", sites=True), 0)
        self.assertEqual(self.old()["weight"], 0)

    def test_without_the_switch_a_selected_site_keeps_its_weight(self):
        self.paused()
        self.assertEqual(self.run_main("--update-site", OLD_HOST), 0)
        self.assertEqual(self.old().get("weight", 1), 0)

    def test_the_plan_reopens_selected_sites_only_when_reopening_was_not_declined(self):
        lines = (HEAD + "    weight: 0\n    headers:\n" + STALE + MODELS).split("\n")
        catalog = {"codex": [{"id": "gpt-9.1"}]}

        def plan(do_unsuppress, keep):
            return core.build_plan(list(lines), [], catalog, {}, do_unsuppress, update_hosts={OLD_HOST}, keep_suppressed=keep)
        # 配对验证模式：不做全部重开，但被选中的站点照旧维护（重开）。
        maintained = plan(False, False)
        self.assertEqual((maintained.reactivate_hosts, len(maintained.unsuppressed)), ({OLD_HOST}, 1))
        # 使用者明确要求保持停用：被选中的站点也不重开。
        declined = plan(False, True)
        self.assertEqual((declined.reactivate_hosts, declined.unsuppressed), (set(), []))
        # 默认：全部重开，这个集合用不上。
        default = plan(True, False)
        self.assertEqual((default.reactivate_hosts, len(default.unsuppressed)), (set(), 1))

    def test_help_text_lists_every_kind_of_closed_upstream(self):
        action = next(item for item in core.build_parser()._actions if "--no-unsuppress" in item.option_strings)
        for fragment in ("weight<=0", "excluded-models", "disabled: true", "被选中"):
            self.assertIn(fragment, action.help)


if __name__ == "__main__":
    unittest.main()
