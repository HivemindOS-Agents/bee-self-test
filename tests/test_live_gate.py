"""HC-1 (11 Dec 2026, an outside review of the live gate): the verdict names every failing check in the step summary,
an overdue listed check with no decision fails, and a shadow.json change keeps every recorded enforce and names the
check of every new entry. Each test runs scripts/live_gate.py the way host-checks.yml does. No network.

  python3 -m unittest discover -s tests -p 'test_live_gate.py'
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GATE = ROOT / "scripts" / "live_gate.py"
RUN = ROOT / "fixtures" / "live-gate-summary"
sys.path.insert(0, str(ROOT / "scripts"))
import live_gate as lg  # noqa: E402


def verdict(ledger_lines, shadow, today):
    """Run `live_gate.py verdict` on a ledger and a shadow.json; (exit, stdout, step summary)."""
    with tempfile.TemporaryDirectory() as tmp:
        ledger, summary, shadow_path = pathlib.Path(tmp, "ledger.jsonl"), pathlib.Path(tmp, "summary.md"), pathlib.Path(tmp, "shadow.json")
        ledger.write_text("".join(json.dumps(e) + "\n" for e in ledger_lines))
        shadow_path.write_text(json.dumps(shadow))
        env = {**os.environ, "LIVE_GATE": str(ledger), "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_JOB": "fixtures"}
        out = subprocess.run([sys.executable, str(GATE), "verdict", "--shadow", str(shadow_path), "--today", today],
                             capture_output=True, text=True, env=env, timeout=60)
        return out.returncode, out.stdout, summary.read_text() if summary.exists() else ""


class StepSummary(unittest.TestCase):
    def test_thirteen_failing_checks_are_thirteen_lines(self):
        """Run 48673447123 (23:33 UTC 10 Dec): 13 failing, GitHub showed 10 of their annotations. All 13 are in the summary."""
        ledger = [json.loads(line) for line in (RUN / "ledger.jsonl").read_text().splitlines() if line.strip()]
        code, stdout, summary = verdict(ledger, json.loads((RUN / "shadow.json").read_text()), "2026-12-10")
        self.assertEqual(code, 1)
        self.assertIn("live gate: 13 failing, 18 report-only", stdout)
        failing = summary.split("Report-only")[0]
        numbered = re.findall(r"^\d+\. (.+?): ", failing, re.M)
        self.assertEqual(len(numbered), 13, summary)
        for cid in ("guard 197 progress stalls and siblings", "guard 280 eval_seal", "guard 281 repo layout",
                    "guard 356 build_first lesson validators", "HB-060 opportunities_hb060"):
            self.assertIn(cid, numbered)
        self.assertIn("## Live gate (fixtures): 13 failing, 18 report-only", summary)
        self.assertEqual(len(re.findall(r"^\d+\. ", summary.split("Report-only")[1], re.M)), 18)

    def test_no_summary_file_is_no_error(self):
        saved = os.environ.pop("GITHUB_STEP_SUMMARY", None)
        try:
            self.assertFalse(lg.write_summary(["a: b"], []))
        finally:
            if saved is not None:
                os.environ["GITHUB_STEP_SUMMARY"] = saved


class Overdue(unittest.TestCase):
    SHADOW = {"checks": [{"id": "B-08r1 commit_gates sweep", "lifecycle": {"stage": "report-only", "since": "2026-11-26", "decideBy": "2026-12-10",
                                                                         "check": "x", "metric": "y"}, "decisions": []}]}

    def test_listed_check_past_its_decide_by_with_no_decision_fails(self):
        code, stdout, summary = verdict([{"check": "B-08r1 commit_gates sweep", "exit": 1}], self.SHADOW, "2026-12-11")
        self.assertEqual(code, 1)
        self.assertIn("past its decide-by date 2026-12-10 with no decision", stdout)
        self.assertIn("1. B-08r1 commit_gates sweep: exit 1, past its decide-by date", summary)

    def test_on_its_decide_by_it_is_still_report_only(self):
        code, stdout, _ = verdict([{"check": "B-08r1 commit_gates sweep", "exit": 1}], self.SHADOW, "2026-12-10")
        self.assertEqual(code, 0, stdout)

    def test_one_extend_with_its_date_keeps_it_report_only(self):
        shadow = json.loads(json.dumps(self.SHADOW))
        shadow["checks"][0]["decisions"].append({"decision": "extend", "at": "2026-12-11", "decideBy": "2026-12-18", "by": "t",
                                                 "reason": "B-08r1: D1 reads numbers as paths"})
        code, stdout, _ = verdict([{"check": "B-08r1 commit_gates sweep", "exit": 1}], shadow, "2026-12-11")
        self.assertEqual(code, 0, stdout)


class ShadowChanges(unittest.TestCase):
    """The history guard's rules, on this repository's own shadow.json as the old state."""

    def setUp(self):
        self.old = json.loads((ROOT / "shadow.json").read_text())
        self.wf = (ROOT / ".github" / "workflows" / "host-checks.yml").read_text()

    def problems(self, new):
        return lg.change_problems(self.old, self.wf, new)

    def entry(self, cid):
        return next(c for c in self.old["checks"] if c["id"] == cid)

    def test_this_shadow_json_against_itself_is_clean(self):
        self.assertEqual(self.problems(json.loads(json.dumps(self.old))), [])

    def test_dropping_a_recorded_enforce_fails_even_with_a_line(self):
        new = json.loads(json.dumps(self.old))
        target = next(c for c in new["checks"] if c["id"] == "guard 356 build_first lesson validators")
        target["decisions"] = [{"decision": "extend", "at": "2026-12-11", "decideBy": "2026-12-18", "by": "t", "reason": "guard 356 parked"}]
        self.assertIn("guard 356 build_first lesson validators", [cid for cid, _ in self.problems(new)])

    def test_dropping_a_rules_enforce_fails(self):
        new = json.loads(json.dumps(self.old))
        enforced = [r for r in new["rules"] if any(d.get("decision") == "enforce" for d in r.get("decisions") or [])]
        self.assertTrue(enforced, "shadow.json holds a rule with an enforce line")
        enforced[0]["decisions"] = [d for d in enforced[0]["decisions"] if d.get("decision") != "enforce"]
        self.assertIn(enforced[0]["id"], [cid for cid, _ in self.problems(new)])

    def test_retired_after_enforce_keeps_the_record(self):
        new = json.loads(json.dumps(self.old))
        target = next(c for c in new["checks"] if c["id"] == "guard 356 build_first lesson validators")
        target["decisions"].append({"decision": "retired", "at": "2026-12-11", "by": "t", "reason": "guard 356 moved to PLAYBOOK guidance"})
        self.assertEqual(self.problems(new), [])

    def test_a_new_entry_whose_reason_does_not_name_its_check_fails(self):
        new = json.loads(json.dumps(self.old))
        new["checks"].append({"id": "guard 999 something new", "lifecycle": {"stage": "report-only", "since": "2026-12-11", "decideBy": "2026-12-18",
                                                                               "check": "x", "metric": "y"},
                              "decisions": [{"decision": "extend", "at": "2026-12-11", "decideBy": "2026-12-18", "by": "t", "reason": "it fails on one file"}]})
        self.assertEqual([cid for cid, _ in self.problems(new)], ["guard 999 something new"])
        new["checks"][-1]["decisions"][0]["reason"] = "guard 999 fails on one file"
        self.assertEqual(self.problems(new), [])

    def test_the_parked_entries_name_their_checks(self):
        """Guards 197 and 280, parked on 11 Dec, each name the check in every reason."""
        for cid in ("guard 197 progress stalls and siblings", "guard 280 eval_seal"):
            entry = self.entry(cid)
            self.assertTrue(entry["decisions"])
            for d in entry["decisions"]:
                self.assertTrue(lg.names_check(d["reason"], cid), d["reason"])


if __name__ == "__main__":
    unittest.main()
