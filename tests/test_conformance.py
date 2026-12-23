"""The checker kit (P11): MANIFEST.json describes fixtures/ exactly, and the runner refuses each wrong kit. No network.

  python3 -m unittest discover -s tests -p 'test_conformance.py'
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import run_conformance as rc  # noqa: E402

MANIFEST = json.loads((ROOT / "MANIFEST.json").read_text())


class ConformanceTest(unittest.TestCase):
    def test_the_manifest_describes_the_fixtures(self):
        self.assertEqual(rc.manifest_problems(ROOT, MANIFEST), [], "changed on purpose? python3 scripts/run_conformance.py --write")

    def test_every_suite_says_what_it_tests_and_runs_a_script_here(self):
        for name, suite in MANIFEST["suites"].items():
            self.assertTrue(suite["about"].endswith("."), name)
            for part in suite.get("command", []):
                if part.startswith("scripts/"):
                    self.assertTrue((ROOT / part).is_file(), f"{name}: {part}")

    def test_the_runner_refuses_wrong_kits(self):
        self.assertEqual(rc.self_test(), 0)

    def test_no_licence_is_claimed_without_its_file(self):
        self.assertEqual(MANIFEST["licence"] is None, not (ROOT / "LICENSE").exists())


if __name__ == "__main__":
    unittest.main()
