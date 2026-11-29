"""B-23r round 2: scripts/lift_rescore.py scores every unreviewed run again once its task set is reviewed, writes the
rescore beside the run, never overwrites, and does nothing while the review does not count. No network, no model.

  python3 -m unittest discover -s tests -p 'test_lift_rescore.py'"""
import copy, json, pathlib, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import lift_run as lr  # noqa: E402
import lift_rescore as rs  # noqa: E402

SKILL = b"---\nname: tx-explain\n---\nA stand-in skill text for the tests.\n"
SKILL_SHA = lr.sha256_bytes(SKILL)


def folder(reviewed):
    """A temporary repository with lift/tx-explain/: the real tasks, pinned to the stand-in skill, and one recorded run."""
    root = pathlib.Path(tempfile.mkdtemp())
    d = root / "lift" / "tx-explain"
    (d / "runs").mkdir(parents=True)
    ts = copy.deepcopy(lr.load_json(ROOT / "lift/tx-explain/tasks.json"))
    ts["skillSha256"] = SKILL_SHA
    ts["tasksetSha256"] = lr.taskset_sha256(ts)
    results = {t["id"]: {"with": {"outcome": "pass"}, "without": {"outcome": "pass" if i else "fail"}} for i, t in enumerate(ts["tasks"])}
    run = {"lift": lr.lift_block(ts, results, "m", "2026-11-27T13:04:01Z", "local", SKILL_SHA), "results": results}
    (d / "runs" / "2026-11-27.json").write_text(json.dumps(run, indent=1) + "\n")
    partial = copy.deepcopy(run)
    partial["lift"]["state"] = "partial"
    (d / "runs" / "2026-11-21.json").write_text(json.dumps(partial, indent=1) + "\n")
    if reviewed:
        ts["reviewedBy"] = {"agent": "hivepunk-86", "owner": "0x18388030512c997a1f5dba692dd682297c387c19", "model": "scout",
                            "review": "https://github.com/HivemindOS-Agents/hivepunk-86/blob/main/reviews/lift-tx-explain-2026-11-29.json"}
        ts["reviewedAt"] = "2026-11-29T09:35:00.000Z"
    (d / "tasks.json").write_text(json.dumps(ts, indent=1) + "\n")
    return root, d


class Rescore(unittest.TestCase):
    def test_nothing_due_while_unreviewed(self):
        root, d = folder(reviewed=False)
        self.assertEqual(rs.due_runs(d)[1], [])
        self.assertEqual(rs.plan(root)[0]["review"], "not reviewed yet")
        self.assertEqual(rs.rescore_skill(d, SKILL, root), ([], []))

    def test_reviewed_set_rescores_the_unreviewed_run_once(self):
        root, d = folder(reviewed=True)
        self.assertEqual([p.name for p in rs.due_runs(d)[1]], ["2026-11-27.json"], "a partial run is not rescored")
        written, refused = rs.rescore_skill(d, SKILL, root)
        self.assertEqual(refused, [])
        self.assertEqual([p.name for p in written], ["2026-11-27.rescored.json"])
        out = lr.load_json(written[0])
        self.assertEqual(out["lift"]["state"], "complete")
        self.assertEqual(out["lift"]["lift"], 1)
        self.assertEqual(out["lift"]["reviewedBy"], "hivepunk-86")
        self.assertEqual(out["rescored"]["from"], "lift/tx-explain/runs/2026-11-27.json")
        self.assertEqual(lr.load_json(d / "runs" / "2026-11-27.json")["lift"]["state"], "unreviewed", "the run itself is never overwritten")
        self.assertEqual(rs.due_runs(d)[1], [], "done once")

    def test_a_changed_skill_is_refused(self):
        root, d = folder(reviewed=True)
        written, refused = rs.rescore_skill(d, b"another skill", root)
        self.assertEqual(written, [])
        self.assertIn("skill file", refused[0][1])
        self.assertEqual(rs.main(["--plan"]), 0)


if __name__ == "__main__":
    unittest.main()
