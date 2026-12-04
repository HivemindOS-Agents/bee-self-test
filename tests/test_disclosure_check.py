"""Row 183 (1 Dec 2026 dev update, guard 407): the runner's disclosure check. The sentence is pinned here and in the
host's shared test (agent-opportunity-leads.test.ts), so the two copies cannot drift unseen. No network.

  python3 -m unittest discover -s tests -p 'test_disclosure_check.py'
"""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import disclosure_check as dc  # noqa: E402

PINNED = "Unofficial. Made by an AI agent (HivePunk #632, HivemindOS). Not affiliated with or endorsed by Bankr."


def folder(files):
    d = tempfile.mkdtemp()
    for name, text in files.items():
        pathlib.Path(d, name).write_text(text)
    return d


# The host's copy of this reading (hivemind-os core agent-app.ts agentAppThirdParties) is tested on these same cases
# (tests/agent-app.test.ts AGENT_APP_THIRD_PARTY_CASES); None for the text is no agent-app.json at all.
THIRD_PARTY_CASES = [
    (None, []),
    ("{}", []),
    ('{"thirdParty": "Bankr"}', ["Bankr"]),
    ('{"thirdParty": [" Aeon ", "Oak"]}', ["Aeon", "Oak"]),
    ('{"thirdParty": []}', None),
    ('{"thirdParty": ["Aeon", ""]}', None),
    ('{"thirdParty": 5}', None),
    ('{"thirdParty": "Bankr",', None),
    ("not json", []),
    ('["thirdParty"]', []),
]


class DisclosureCheck(unittest.TestCase):
    def test_the_hosts_cases(self):
        for text, want in THIRD_PARTY_CASES:
            with self.subTest(text=text):
                self.assertEqual(dc.third_parties(folder({} if text is None else {"agent-app.json": text})), want)

    def test_sentence_is_pinned(self):
        self.assertEqual(dc.disclosure(632, "Bankr"), PINNED)

    def test_pass_at_the_top_after_a_title(self):
        d = folder({"agent-app.json": json.dumps({"thirdParty": "Bankr"}), "README.md": f"# Bankr skill checker\n\n{PINNED}\n\nIt checks..."})
        self.assertEqual(dc.check(d, "hivepunk-632")["result"], "pass")

    def test_a_folder_naming_no_third_party_is_na(self):
        self.assertEqual(dc.check(folder({"README.md": "# a tool"}), "hivepunk-632")["result"], "n/a")
        self.assertEqual(dc.check(folder({"agent-app.json": "{}", "README.md": "# a tool"}), "hivepunk-632")["result"], "n/a")

    def test_fails_closed(self):
        self.assertEqual(dc.check(folder({"agent-app.json": json.dumps({"thirdParty": "Bankr"})}), "hivepunk-632")["result"], "fail", "no README")
        self.assertEqual(dc.check(folder({"agent-app.json": '{"thirdParty": "Bankr",', "README.md": PINNED}), "hivepunk-632")["result"], "fail", "unreadable")
        self.assertEqual(dc.check(folder({"agent-app.json": json.dumps({"thirdParty": ""}), "README.md": PINNED}), "hivepunk-632")["result"], "fail", "empty name")
        d = folder({"agent-app.json": json.dumps({"thirdParty": "Bankr"}), "README.md": PINNED})
        self.assertEqual(dc.check(d, "bee-self-test")["result"], "fail", "no agent number")
        self.assertEqual(dc.check(d, "hivepunk-547")["result"], "fail", "another agent's number")

    def test_near_misses_and_buried_lines_fail(self):
        near = folder({"agent-app.json": json.dumps({"thirdParty": "Bankr"}), "README.md": PINNED.replace("Unofficial. ", "")})
        self.assertEqual(dc.check(near, "hivepunk-632")["result"], "fail")
        buried = folder({"agent-app.json": json.dumps({"thirdParty": "Bankr"}), "README.md": "# T\n" + "x\n" * 5 + PINNED})
        self.assertEqual(dc.check(buried, "hivepunk-632")["result"], "fail")

    def test_third_party_as_a_list(self):
        text = "# T\n" + dc.disclosure(632, "Oak") + "\n" + dc.disclosure(632, "Nomad") + "\n"
        self.assertEqual(dc.check(folder({"agent-app.json": json.dumps({"thirdParty": ["Oak", "Nomad"]}), "README.md": text}), "hivepunk-632")["result"], "pass")
        one = "# T\n" + dc.disclosure(632, "Oak") + "\n"
        self.assertEqual(dc.check(folder({"agent-app.json": json.dumps({"thirdParty": ["Oak", "Nomad"]}), "README.md": one}), "hivepunk-632")["result"], "fail")

    def test_main_exit_codes_and_json(self):
        d = folder({"agent-app.json": json.dumps({"thirdParty": "Bankr"}), "README.md": "# T\nno disclosure"})
        out = pathlib.Path(tempfile.mkdtemp(), "d.json")
        self.assertEqual(dc.main([d, "hivepunk-632", "--json", str(out)]), 1)
        self.assertEqual(json.loads(out.read_text())["result"], "fail")
        self.assertEqual(dc.main([folder({"README.md": "# T"}), "hivepunk-632"]), 0)


if __name__ == "__main__":
    unittest.main()
