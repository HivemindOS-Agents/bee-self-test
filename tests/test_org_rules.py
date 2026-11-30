"""Guard 330 (30 Nov 2026 dev update, section 81.6): main's branch rules are checked on every repository in the org's
own listing, never a fixed list. A repository in the listing with no non_fast_forward or no deletion rule on its
default branch fails host-checks within one scan. No network: the listing and rules are canned answers.

  python3 -m unittest discover -s tests -p 'test_org_rules.py'
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import security_hygiene as sh  # noqa: E402

FIX = json.loads((ROOT / "fixtures" / "org-hygiene" / "listing-one-unruled.json").read_text())
ORG = "HivemindOS-Agents"


class Api:
    """Canned GitHub API: the org listing (paged) and each repository's rules for its default branch."""

    def __init__(self, listing, rules, fail=()):
        self.listing, self.rules, self.fail, self.seen = listing, rules, set(fail), []

    def __call__(self, url, token=None):
        self.seen.append(url)
        if url in self.fail:
            return 502, {}, ""
        prefix = f"https://api.github.com/orgs/{ORG}/repos?type=public&per_page=100&page="
        if url.startswith(prefix):
            n = int(url[len(prefix):])
            return 200, {}, json.dumps(self.listing[(n - 1) * 100:n * 100])
        for repo, rules in self.rules.items():
            if url.startswith(f"https://api.github.com/repos/{repo}/rules/branches/"):
                return 200, {}, json.dumps(rules)
        return 404, {}, '{"message": "Not Found"}'


class OrgRules(unittest.TestCase):
    def test_the_one_unruled_repository_in_the_listing_fails(self):
        problems, unread, archived = sh.org_rule_problems(ORG, get=Api(FIX["listing"], FIX["rules"]))
        self.assertEqual(problems, [f"C: {ORG}/hivepunk-115 main has no non_fast_forward rule",
                                    f"C: {ORG}/hivepunk-115 main has no deletion rule"])
        self.assertEqual(unread, [])
        self.assertEqual(archived, [f"{ORG}/hivepunk-old"])

    def test_every_listed_repository_is_read_not_a_fixed_list(self):
        api = Api(FIX["listing"], FIX["rules"])
        sh.org_rule_problems(ORG, get=api)
        read = sorted(u.split("/repos/", 1)[1].split("/rules/")[0] for u in api.seen if "/rules/branches/" in u)
        self.assertEqual(read, [f"{ORG}/bee-scouts", f"{ORG}/hivepunk-104", f"{ORG}/hivepunk-115"])

    def test_the_default_branch_is_the_one_read(self):
        listing = [dict(FIX["listing"][0], default_branch="trunk")]
        api = Api(listing, FIX["rules"])
        problems, unread, _ = sh.org_rule_problems(ORG, get=api)
        self.assertIn(f"https://api.github.com/repos/{ORG}/bee-scouts/rules/branches/trunk", api.seen)
        self.assertEqual((problems, unread), ([], []))

    def test_all_ruled_passes(self):
        rules = dict(FIX["rules"], **{f"{ORG}/hivepunk-115": FIX["rules"][f"{ORG}/bee-scouts"]})
        self.assertEqual(sh.org_rule_problems(ORG, get=Api(FIX["listing"], rules))[:2], ([], []))

    def test_a_listing_over_one_page_is_read_to_its_end(self):
        listing = [{"full_name": f"{ORG}/r{i}", "default_branch": "main"} for i in range(101)]
        rules = {f"{ORG}/r{i}": FIX["rules"][f"{ORG}/bee-scouts"] for i in range(100)}
        rules[f"{ORG}/r100"] = []
        problems, unread, _ = sh.org_rule_problems(ORG, get=Api(listing, rules))
        self.assertEqual(unread, [])
        self.assertEqual(problems, [f"C: {ORG}/r100 main has no non_fast_forward rule", f"C: {ORG}/r100 main has no deletion rule"])

    def test_an_empty_or_unread_listing_is_never_clean(self):
        for api in (Api([], FIX["rules"]),
                    Api(FIX["listing"], FIX["rules"], fail={f"https://api.github.com/orgs/{ORG}/repos?type=public&per_page=100&page=1"})):
            problems, unread, _ = sh.org_rule_problems(ORG, get=api)
            self.assertEqual(problems, [])
            self.assertEqual(len(unread), 1, unread)

    def test_a_rules_read_that_fails_is_unread_not_a_pass(self):
        api = Api(FIX["listing"], FIX["rules"], fail={f"https://api.github.com/repos/{ORG}/hivepunk-104/rules/branches/main"})
        problems, unread, _ = sh.org_rule_problems(ORG, get=api)
        self.assertEqual(unread, [f"{ORG}/hivepunk-104 rules (HTTP 502)"])


if __name__ == "__main__":
    unittest.main()
