"""Guard 281 (27 Nov 2026 dev update, row 117): every hivepunk-* and agent-* repository in the org's own public listing
presents as a tools repository. The pairing of repo_layout.json with the host's core (agent-repo-layout.ts, private) is
checked against the .gitattributes the host wrote; the live read runs on a canned GitHub API. No network.

  python3 -m unittest discover -s tests -p 'test_repo_layout.py'
"""
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr, redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import repo_layout as rl  # noqa: E402

RULES = rl.rules()
# The host added social/log on 17 Dec 2026. Captured from hivepunk-547 at f6e501f4.
HOST = (ROOT / "fixtures" / "repo-layout" / "gitattributes-core-2026-12-17.txt").read_text()
ORG = "HivemindOS-Agents"
HEALTH = {"code_files": 80, "code_test_files": 32, "code_bytes": 407776, "docs_files": 931, "logs_data_files": 480, "media_bytes": 6384208,
          "code_file_share": 0.0517, "code_nonmedia_byte_share": 0.0831}
README = "# HivePunk #632\n\n## Tools\n\n- [`card-lint`](./tools/card-lint/): Lints a card (has a self-test)\n\n## Links\n\n- card\n"


class TreeReadTest(unittest.TestCase):
    def test_social_log_requires_the_host_journal_mark(self):
        paths = ["social/log/2026-12-17.jsonl", "tools/card-lint/self_test.py"]
        self.assertEqual(rl.problems(paths, README, HOST, HEALTH, set(), RULES), [])
        old = (ROOT / "fixtures" / "repo-layout" / "gitattributes-core-2026-12-08.txt").read_text()
        findings = rl.problems(paths, README, old, HEALTH, set(), RULES)
        self.assertEqual({f["kind"] for f in findings}, {"journal-unmarked", "rules-drift"})


    def test_tree_above_one_mib_and_explicit_overflow(self):
        tree = "https://api.github.com/repos/org/demo/git/trees/main?recursive=1"
        large = json.dumps({"tree": ["a" * 1048576], "truncated": False})
        for url, data, success in [(tree, large, True), (tree, large * 8, False),
                                   ("https://example.org/", large, False)]:
            reply = io.BytesIO(data.encode())
            reply.status, reply.headers = 200, {}
            with patch("urllib.request.urlopen", return_value=reply):
                status, _, text = rl.security_hygiene.fetch(url)
            self.assertEqual((status, text), (200, data) if success else (None, ""))


class Api:
    """Canned answers: the org listing, each repository's tree, files, commits before the row's start, the tools/
    tree then, and bee-scouts' health files."""

    def __init__(self, repos, truncated=()):
        self.repos, self.truncated, self.seen = repos, set(truncated), []

    def __call__(self, url, token=None):
        self.seen.append(url)
        if url.startswith(f"{rl.API}/orgs/{ORG}/repos"):
            return 200, {}, json.dumps([{"full_name": f"{ORG}/{n}", "name": n, "default_branch": "main", "private": False, "archived": n.endswith("-old")} for n in self.repos])
        if url.startswith(f"{rl.RAW}/{ORG}/{rl.SCOUTS}/main/health/"):
            n = url.rsplit("/", 1)[1][:-5]
            for name, r in self.repos.items():
                if name == f"hivepunk-{n}" and "health" in r:
                    return 200, {}, json.dumps(r["health"])
            return 404, {}, ""
        for name, r in self.repos.items():
            full = f"{ORG}/{name}"
            if url == f"{rl.API}/repos/{full}/git/trees/main?recursive=1":
                return 200, {}, json.dumps({"sha": "c0", "truncated": name in self.truncated, "tree": [{"path": p, "type": "blob"} for p in r["paths"]]})
            if url.startswith(f"{rl.RAW}/{full}/main/"):
                text = r["files"].get(url.rsplit("/", 1)[1])
                return (200, {}, text) if text is not None else (404, {}, "")
            if url.startswith(f"{rl.API}/repos/{full}/commits?"):
                return 200, {}, json.dumps([{"commit": {"tree": {"sha": f"{name}-root"}}}] if r.get("old") is not None else [])
            if url == f"{rl.API}/repos/{full}/git/trees/{name}-root":
                return 200, {}, json.dumps({"tree": [{"path": "tools", "type": "tree", "sha": f"{name}-tools"}]})
            if url == f"{rl.API}/repos/{full}/git/trees/{name}-tools":
                return 200, {}, json.dumps({"tree": [{"path": t, "type": "tree"} for t in r["old"]]})
        return 404, {}, '{"message": "Not Found"}'


def fleet():
    tools = ["tools/card-lint/lint.py", "tools/card-lint/self_test.py"]
    return {
        "hivepunk-632": {"paths": ["README.md", ".gitattributes", "work/a.md", *tools, "tools/self-launch/intent.md", "tools/seed-row/check.py"],
                         "files": {"README.md": README, ".gitattributes": HOST}, "old": ["card-lint"], "health": {"status": "repairing", "repo": HEALTH}},
        "hivepunk-86": {"paths": ["README.md", "work/a.md", *tools], "files": {"README.md": "# HivePunk #86\n"}, "old": ["card-lint"], "health": {"status": "needs_funding", "repo": HEALTH}},
        "agent-1649cd-667": {"paths": ["README.md", "work/a.md"], "files": {"README.md": "# Foil\n"}, "old": []},
        "bee-scouts": {"paths": ["README.md"], "files": {}},
        "hivepunk-old": {"paths": [], "files": {}},
    }


class Pairing(unittest.TestCase):
    def test_the_rules_render_the_hosts_own_gitattributes_byte_for_byte(self):
        self.assertEqual(rl.attributes_text(RULES), HOST)

    def test_the_guard_texts_thirteen_folders_are_all_in_the_rules(self):
        for d in ("work", "logs", "research", "proofs", "builder-index", "reviews", "repairs", "posts", "watchdog", "progress", "media", "launch", "skills"):
            self.assertIn(d, RULES["journalDirs"])

    def test_the_fixture_cases(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(rl.self_test(), 0, out.getvalue())


class Live(unittest.TestCase):
    def test_every_agent_repository_in_the_listing_and_nothing_else(self):
        reports, unread, archived = rl.read_org(ORG, RULES, get=Api(fleet()))
        self.assertEqual(unread, [])
        self.assertEqual(archived, [f"{ORG}/hivepunk-old"])
        self.assertEqual(sorted(r["repo"] for r in reports), ["agent-1649cd-667", "hivepunk-632", "hivepunk-86"])

    def test_levels(self):
        reports = {r["repo"]: r for r in rl.read_org(ORG, RULES, get=Api(fleet()))[0]}
        got = lambda name: sorted((f["kind"], f.get("tool"), f["level"]) for f in reports[name]["findings"])
        # The host's launch intent alone (hostFiles) is no tool; the agent's own new tools/seed-row/ is.
        self.assertEqual(got("hivepunk-632"), [("index-omits", "seed-row", "enforced"), ("no-self-test", "seed-row", "enforced")])
        self.assertEqual({f[2] for f in got("hivepunk-86")}, {"report"})
        self.assertIn(("no-attributes", None, "report"), got("hivepunk-86"))
        self.assertEqual({f[2] for f in got("agent-1649cd-667")}, {"report"})
        self.assertNotIn("health-fields", [f[0] for f in got("agent-1649cd-667")])
        self.assertEqual(reports["hivepunk-86"]["kind"], "paused")

    def test_a_truncated_tree_is_unread_never_judged(self):
        reports, unread, _ = rl.read_org(ORG, RULES, get=Api(fleet(), truncated=["hivepunk-632"]))
        self.assertEqual(len(unread), 1)
        self.assertIn("truncated", unread[0])
        self.assertNotIn("hivepunk-632", [r["repo"] for r in reports])

    def test_an_unparseable_health_file_is_unread(self):
        repos = fleet()
        api = Api(repos)
        base = api.__call__

        def broken(url, token=None):
            if url.endswith("/health/632.json"):
                return 200, {}, "{not json"
            return base(url, token)
        reports, unread, _ = rl.read_org(ORG, RULES, get=broken)
        self.assertTrue(any("632.json" in u for u in unread))

    def test_an_empty_listing_is_unread(self):
        reports, unread, _ = rl.read_org(ORG, RULES, get=Api({}))
        self.assertEqual(reports, [])
        self.assertEqual(len(unread), 1)

    def test_the_exit_follows_the_scope(self):
        reports, unread, archived = rl.read_org(ORG, RULES, get=Api(fleet()))
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"repos": reports, "unread": unread, "archivedSkipped": archived}, f)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(rl.main(["--from", f.name, "--scope", "enforced"]), 1)
            self.assertEqual(rl.main(["--from", f.name, "--scope", "report"]), 1)
            clean = [r for r in reports if r["repo"] != "hivepunk-632"]
            json.dump({"repos": clean, "unread": []}, open(f.name, "w"))
            self.assertEqual(rl.main(["--from", f.name, "--scope", "enforced"]), 0)
            json.dump({"repos": clean, "unread": ["x"]}, open(f.name, "w"))
            self.assertEqual(rl.main(["--from", f.name, "--scope", "enforced"]), 2)
        pathlib.Path(f.name).unlink()


if __name__ == "__main__":
    unittest.main()
