"""Guard 337 (30 Nov 2026 dev update, row 144, section 81.4): an empty or stale reviewed-advisory feed is not an
all-clear. On Monday to Friday a reviewed feed more than 72 h old needs an escalation note in the day's file, and the
scan then also reads the unreviewed feed. Every day it reads each watched repository's own advisories and security
releases (scripts/watched-repos.json plus outside/seed.json), and a repository GHSA or security release missing from
the seen-links list fails (part b). No network: GitHub's answers are fixtures/advisory-watch/.

  python3 -m unittest discover -s tests -p 'test_advisory_watch.py'
"""
import datetime as dt
import io
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import advisory_watch as aw  # noqa: E402

FIX = os.path.join(ROOT, "fixtures", "advisory-watch")
UTC = dt.timezone.utc
MON = dt.datetime(2026, 11, 30, 13, 5, 1, tzinfo=UTC)   # 110 h after GHSA-rj59-9f77-mvg5
FRI = dt.datetime(2026, 11, 27, 12, 0, tzinfo=UTC)       # 37 h after it: fresh
SAT = dt.datetime(2026, 11, 28, 23, 0, tzinfo=UTC)      # 72.1 h after it, on a weekend
REPOS = ["modelcontextprotocol/servers", "modelcontextprotocol/inspector", "coinbase/x402"]


def fixture(name):
    with open(os.path.join(FIX, name)) as f:
        return f.read()


class GitHub:
    """Canned API: path prefix -> (status, body). Records every URL asked."""

    def __init__(self, reviewed="reviewed-2026-11-30.json", fail=()):
        self.reviewed, self.fail, self.seen = reviewed, fail, []

    def __call__(self, url, token=None):
        self.seen.append(url)
        if any(f in url for f in self.fail):
            return 503, {}, ""
        if "/advisories?type=reviewed" in url:
            return 200, {}, fixture(self.reviewed) if self.reviewed else "[]"
        if "/advisories?type=unreviewed" in url:
            return 200, {}, fixture("unreviewed-page.json")
        if url.startswith("https://api.github.com/repos/modelcontextprotocol/servers/security-advisories"):
            return 200, {}, fixture("repo-servers.json")
        if "/security-advisories" in url:
            return 200, {}, "[]"
        if url.startswith("https://api.github.com/repos/modelcontextprotocol/inspector/releases"):
            return 200, {}, fixture("releases-inspector.json")
        if "/releases?" in url:
            return 200, {}, "[]"
        return 404, {}, ""


DAILY = ["repo_advisories"] * 3 + ["repo_releases"] * 3


class Scan(unittest.TestCase):
    def test_a_weekday_drought_escalates_and_reads_further(self):
        api = GitHub()
        rows = aw.scan(MON, REPOS, get=api)
        lines = [r["line"] for r in rows]
        self.assertEqual(lines, ["feed_freshness", "escalation", "unreviewed_feed"] + DAILY + ["status"])
        self.assertEqual(rows[0]["newestReviewed"], {"ghsa": "GHSA-rj59-9f77-mvg5", "published": "2026-11-25T22:54:30Z"})
        self.assertEqual((rows[0]["ageHours"], rows[0]["stale"], rows[0]["weekday"]), (110.2, True, True))
        self.assertTrue(rows[1]["note"].startswith("Escalation:"))
        self.assertEqual(rows[2]["count"], 3)
        self.assertIn("published=%3E%3D2026-11-25T22%3A54%3A30Z", next(u for u in api.seen if "unreviewed" in u))
        servers = next(r for r in rows if r.get("repo") == "modelcontextprotocol/servers")
        self.assertIn("GHSA-6663-fm5v-gqm5", [a["ghsa"] for a in servers["advisories"]])
        self.assertEqual(rows[-1], {"line": "status", "status": "escalated", "unread": []})
        self.assertEqual(aw.check(rows, REPOS), ([], []))

    def test_a_fresh_feed_still_reads_the_watched_repositories_and_is_ok(self):
        api = GitHub()
        rows = aw.scan(FRI, REPOS, get=api)
        self.assertEqual([r["line"] for r in rows], ["feed_freshness"] + DAILY + ["status"])
        self.assertFalse(any("unreviewed" in u for u in api.seen), "the unreviewed feed only on a stale day")
        self.assertEqual(len(api.seen), 1 + 2 * len(REPOS))
        self.assertEqual(rows[-1]["status"], "ok")
        self.assertEqual(aw.check(rows, REPOS), ([], []))

    def test_an_empty_reviewed_feed_never_reads_ok(self):
        rows = aw.scan(MON, REPOS, get=GitHub(reviewed=None))
        self.assertTrue(rows[0]["stale"])
        self.assertIsNone(rows[0]["newestReviewed"])
        self.assertEqual(rows[1]["line"], "escalation")
        self.assertEqual(rows[-1]["status"], "stop")
        self.assertNotIn(aw.ALL_CLEAR, aw.dump(rows))
        problems, _ = aw.check(rows, REPOS)
        self.assertIn("the reviewed feed answered with no advisory: an empty feed is not an all-clear", problems)

    def test_an_unread_reviewed_feed_stops(self):
        rows = aw.scan(MON, REPOS, get=GitHub(fail=("type=reviewed",)))
        self.assertEqual(rows[-1]["status"], "stop")
        self.assertTrue(aw.check(rows, REPOS)[1])

    def test_an_unread_watched_repository_stops(self):
        rows = aw.scan(MON, REPOS, get=GitHub(fail=("coinbase/x402",)))
        self.assertEqual(rows[-1]["status"], "stop")
        self.assertEqual(aw.check(rows, REPOS)[1], ["coinbase/x402 advisories (HTTP 503)", "coinbase/x402 releases (HTTP 503)"])
        fresh = aw.scan(FRI, REPOS, get=GitHub(fail=("coinbase/x402/releases",)))
        self.assertEqual(fresh[-1]["status"], "stop", "on a fresh day too")


class SeenLinks(unittest.TestCase):
    """Part b: a tracked repo's security release or repository GHSA missing from the seen-links list fails."""

    def test_the_scan_keeps_each_new_link_once_with_its_first_day(self):
        seen = {"v": 1, "links": []}
        rows = aw.scan(MON, REPOS, get=GitHub(), seen=seen)
        line = next(r for r in rows if r["line"] == "seen_links")
        urls = [l["url"] for l in seen["links"]]
        self.assertIn("https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5", urls)
        self.assertIn("https://github.com/modelcontextprotocol/inspector/releases/tag/0.17.4", urls)
        self.assertNotIn("https://github.com/modelcontextprotocol/inspector/releases/tag/0.17.3", urls, "a release with no security fix is not tracked")
        self.assertEqual(line["new"], urls)
        self.assertEqual({l["firstSeen"] for l in seen["links"]}, {"2026-11-30"})
        self.assertEqual(aw.check(rows, REPOS, seen), ([], []))
        again = aw.scan(MON + dt.timedelta(days=1), REPOS, get=GitHub(), seen=seen)
        self.assertEqual(next(r for r in again if r["line"] == "seen_links")["new"], [])
        self.assertEqual(len(seen["links"]), len(urls))

    def test_the_30_nov_case_missing_from_the_list_fails(self):
        rows = aw.scan(MON, REPOS, get=GitHub())
        listed = {"links": [{"url": u} for u, *_ in aw.day_links(rows) if "GHSA-6663" not in u]}
        problems, _ = aw.check(rows, REPOS, listed)
        self.assertEqual(problems, ["tracked repo advisory not in seen-links: "
                                    "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5"])

    def test_a_security_fixes_release_missing_from_the_list_fails(self):
        rows = aw.scan(FRI, REPOS, get=GitHub())
        listed = {"links": [{"url": u} for u, *_ in aw.day_links(rows) if "/releases/" not in u]}
        self.assertEqual(aw.check(rows, REPOS, listed)[0],
                         ["tracked repo security release not in seen-links: https://github.com/modelcontextprotocol/inspector/releases/tag/0.17.4"])

    def test_the_cli_stops_when_the_list_cannot_be_read(self):
        day = os.path.join(FIX, "drought-no-escalation.jsonl")
        with mock.patch("sys.stderr", io.StringIO()) as err:
            self.assertEqual(aw.main(["check", day, "--seen", os.path.join(FIX, "no-such-list.json")]), 2)
        self.assertIn("STOP empty_security_setting", err.getvalue())

    def test_the_published_list_reads(self):
        seen = aw.read_seen()
        self.assertTrue(seen["links"], "seeded with every link read when it was published")
        self.assertEqual(len({l["url"] for l in seen["links"]}), len(seen["links"]))


class Check(unittest.TestCase):
    def test_the_drought_with_no_escalation_note_fails(self):
        problems, unread = aw.check(aw.read_day(os.path.join(FIX, "drought-no-escalation.jsonl")), REPOS)
        self.assertEqual(unread, [])
        self.assertIn("the newest reviewed advisory is 110 h old on a weekday (Mon) and the day's file has no "
                      "escalation note", problems)
        self.assertIn("the day's scan did not read coinbase/x402's releases", problems, "every day, not only on a stale one")

    def test_an_empty_feed_said_as_0_findings_ok_fails(self):
        problems, _ = aw.check(aw.read_day(os.path.join(FIX, "empty-feed-all-clear.jsonl")), REPOS)
        self.assertIn("an empty or stale reviewed feed is reported as an all-clear", problems)
        self.assertIn("the newest reviewed advisory is absent on a weekday (Mon) and the day's file has no escalation note", problems)

    def test_the_age_is_worked_out_again_not_taken_from_the_file(self):
        rows = aw.read_day(os.path.join(FIX, "drought-no-escalation.jsonl"))
        rows[0].update({"ageHours": 1, "stale": False})
        self.assertTrue(aw.check(rows, REPOS)[0])

    def test_a_weekend_drought_needs_no_note_but_friday_does(self):
        sat = aw.scan(SAT, REPOS, get=GitHub())
        repos = [r for r in sat if r["line"] in ("repo_advisories", "repo_releases")]
        bare = [sat[0], *repos, {"line": "status", "status": "escalated"}]
        self.assertEqual(aw.check(bare, REPOS), ([], []))
        fri_late = dict(sat[0], checkedAt="2026-11-27T12:00:00Z",
                        newestReviewed={"ghsa": "GHSA-x", "published": "2026-11-24T00:00:00Z"})  # 84 h, a Friday
        self.assertTrue(aw.check([fri_late, *repos, {"line": "status", "status": "escalated"}], REPOS)[0])

    def test_an_escalation_that_skipped_a_watched_repository_fails(self):
        rows = [r for r in aw.scan(MON, REPOS, get=GitHub()) if r.get("repo") != "coinbase/x402"]
        self.assertEqual(aw.check(rows, REPOS)[0], ["the day's scan did not read coinbase/x402's advisories",
                                                    "the day's scan did not read coinbase/x402's releases"])

    def test_no_feed_freshness_line_fails(self):
        self.assertTrue(aw.check([{"line": "status", "status": "ok"}], REPOS)[0])

    def test_the_cli_exit_codes(self):
        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            seen = os.path.join(FIX, "seen-links-empty.json")
            self.assertEqual(aw.main(["check", os.path.join(FIX, "drought-no-escalation.jsonl"), "--seen", seen]), 1)
            self.assertEqual(aw.main(["check", os.path.join(FIX, "empty-feed-all-clear.jsonl"), "--seen", seen]), 1)
            self.assertEqual(aw.main(["check", os.path.join(FIX, "no-such-day.jsonl")]), 2)


class Watched(unittest.TestCase):
    def test_the_published_list_and_the_outside_seed(self):
        repos = aw.watched()
        for r in ("modelcontextprotocol/servers", "modelcontextprotocol/inspector", "coinbase/x402", "coinbase/agentkit"):
            self.assertIn(r, repos)
        with open(os.path.join(ROOT, "outside", "seed.json")) as f:
            seed = [e["repo"] for e in json.load(f)["entries"]]
        self.assertTrue(set(seed) <= set(repos))
        self.assertEqual(len(repos), len({r.lower() for r in repos}))


if __name__ == "__main__":
    unittest.main()
