"""Guards 195, 196 and 197 (25 Nov 2026 dev update, section 58, row 63): the progress-file checks, on their fixtures
(fixtures/progress-log/cases.json, each replayed into a git repository) and on the parts that decide the exit. No
network.

  python3 -m unittest discover -s tests -p 'test_progress_log.py'
"""
import datetime
import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import git_history  # noqa: E402
import progress_log as pl  # noqa: E402



def case(prefix):
    return next(c for c in pl.fixture_cases()["cases"] if c["name"].startswith(prefix))


def kinds(problems):
    return sorted((p["guard"], p["kind"], p.get("tool")) for p in problems)


class Format(unittest.TestCase):
    def test_the_hosts_own_file_parses(self):
        info = pl.parse(pl.fixture_cases()["realFile"])
        self.assertTrue(info["open"])
        self.assertEqual(info["tool"], "gfx950-step-headings-check")
        self.assertEqual([(l["status"], l["at"].isoformat()) for l in info["lines"]], [("building", "2026-11-30T14:24:00+00:00")])
        self.assertEqual(info["bad"], [])

    def test_a_status_the_host_does_not_write_is_not_a_line(self):
        text = "- open: yes\n- 2026-11-30 10:00 UTC · status: thinking · changed: none · next: x · eta: 1 check-in · spent: $0.00\n"
        self.assertEqual(pl.parse(text)["lines"], [])
        self.assertEqual(len(pl.parse(text)["bad"]), 1)

    def test_the_sibling_rule_is_the_hosts(self):
        self.assertTrue(pl.sibling("uniswap-v4-upgrade-watch-2", "uniswap-v4-upgrade-watch"))
        self.assertTrue(pl.sibling("uniswap-v4-hooks-index", "uniswap-v4-upgrade-watch"))
        self.assertFalse(pl.sibling("hf-card-lint-action", "hf-dataset-card-lint"))
        self.assertFalse(pl.sibling("uniswap-v4-upgrade-watch", "uniswap-v4-upgrade-watch"))

    def test_the_deadline_is_twice_the_hosts_measured_time(self):
        self.assertEqual(pl.deadline(4), datetime.timedelta(hours=2, minutes=10))
        self.assertEqual(pl.deadline(8), datetime.timedelta(hours=4, minutes=10))
        self.assertGreater(pl.deadline(4), 2 * datetime.timedelta(hours=1, minutes=3, seconds=10))


class Fixtures(unittest.TestCase):
    def test_every_case(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(pl.self_test(), 0, out.getvalue())

    def test_196_fails_on_the_bad_commit_and_passes_once_the_line_rides_with_the_tool(self):
        bad = case("196 bad")
        self.assertEqual(kinds(pl.run_case(bad)), [("196", "progress-only", None)])
        good = {**bad, "steps": [s for s in bad["steps"] if s["subject"] != "progress: gfx950-step-headings-check step 1"]}
        self.assertEqual(kinds(pl.run_case(good)), [])

    def test_197_fails_with_no_flag_and_passes_with_it(self):
        self.assertEqual(kinds(pl.run_case(case("197 bad: open, no tool change"))), [("197", "stalled", "hf-dataset-card-lint")])
        self.assertEqual(kinds(pl.run_case(case("197 good: the same, flagged"))), [])

    def test_195_fails_with_no_file_and_passes_with_one(self):
        bad = case("195 bad")
        self.assertEqual(kinds(pl.run_case(bad)), [("195", "missing-progress", "csv-schema-check")])
        steps = [dict(s) for s in bad["steps"]]
        for s in steps:
            if "tools/csv-schema-check/check.py" in s.get("write", {}):
                s["write"] = {**s["write"], "progress/csv-schema-check.md": "- tool: tools/csv-schema-check/\n- open: no\n"}
        self.assertEqual(kinds(pl.run_case({**bad, "steps": steps})), [])


class Exit(unittest.TestCase):
    def test_guard_196_is_judged_on_its_window_only(self):
        now = git_history.ts("2026-12-05T00:00:00Z")
        rows = [{"guard": "196", "at": "2026-11-26T00:00:00Z"}, {"guard": "196", "at": "2026-12-01T00:00:00Z"}, {"guard": "195", "at": "2026-11-20T00:00:00Z"}]
        self.assertEqual([r["at"] for r in pl.judge(rows, ["196"], 7, now)], ["2026-12-01T00:00:00Z"])
        self.assertEqual(len(pl.judge(rows, ["195", "196"], None, now)), 3)
        self.assertEqual([r["guard"] for r in pl.judge(rows, ["195"], 7, now)], ["195"])

    def test_a_repository_that_cannot_be_read_is_a_stop(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(pl.main([tmp]), 2)

    def test_an_unread_org_listing_is_a_stop_never_a_pass(self):
        import security_hygiene
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(security_hygiene, "read_org", return_value=([], [], "the listing holds no repository")), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(pl.main(["--org", "HivemindOS-Agents", "--into", tmp]), 2)

    def test_the_listing_is_filtered_to_agent_repositories(self):
        import security_hygiene
        listed = [("O/hivepunk-632", "main"), ("O/agent-1649cd-667", "main"), ("O/bee-scouts", "main"), ("O/bee-self-test", "main"), ("O/datacard-lint", "main")]
        with mock.patch.object(security_hygiene, "read_org", return_value=(listed, ["O/hivepunk-old"], None)):
            self.assertEqual(pl.org_repos("O"), (["O/agent-1649cd-667", "O/hivepunk-632"], ["O/hivepunk-old"]))


if __name__ == "__main__":
    unittest.main()
