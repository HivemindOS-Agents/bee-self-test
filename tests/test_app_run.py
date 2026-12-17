"""The headless run of an agent's app (scripts/app_run.py; 30 Nov 2026 rows 165 and 174, built 5 Dec 2026).

The cases for app.out and the app's manifest are the ones the host's shared test holds (hivemind-os core
tests/agent-app.test.ts AGENT_APP_RUN_OUT_CASES and its manifest tests), so the two copies cannot drift unseen. The
record job's re-read of the run file is checked here, and, when Chrome is on the machine, two small pages are run for
real: one with window.hiveAppRun, one through #input, #run and #out, and a page that reaches for the network fails.
With APP_RUN_NEED_CHROME=1 (the workflow's self-test) a missing Chrome fails instead of skipping.

  python3 -m unittest discover -s tests -p 'test_app_run.py'
"""
import datetime
import hashlib
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import app_run  # noqa: E402

# core AGENT_APP_RUN_OUT_CASES
RUN_OUT_CASES = [("ok", "ok\n"), ("ok\n", "ok\n"), ("", "\n"), ("a\nb", "a\nb\n"), ("a\n\n", "a\n\n")]
ENV = {"APP": "632-card-check", "COMMIT": "a" * 40, "REVIEWER": "864", "REVIEWER_OWNER": "0x" + "B" * 40,
       "BUILDER_OWNER": "0x" + "c" * 40, "RUN_URL": "https://github.com/HivemindOS-Agents/bee-self-test/actions/runs/123"}
NOW = datetime.datetime(2026, 12, 5, 4, 5, 6, tzinfo=datetime.timezone.utc)


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def app_folder(files):
    d = tempfile.mkdtemp(prefix="app-run-test-")
    for name, text in files.items():
        path = pathlib.Path(d, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return d


MANIFEST = json.dumps({"v": 1, "kind": "hive.agent-app.v1", "slug": "card-check", "fixtures": ["fixtures/good", "fixtures/bad"]})


class RunOut(unittest.TestCase):
    def test_cold_start_can_take_longer_than_a_page_but_a_stall_still_fails(self):
        folder = app_folder({"agent-app.json": MANIFEST, "index.html": "<!doctype html>"})
        self.addCleanup(shutil.rmtree, folder)

        def slow(method, params=None, session=None, timeout=app_run.LOAD_SECONDS):
            if timeout < 25:
                raise TimeoutError(method)
            return {"product": "Chrome/test"}

        with mock.patch.object(app_run, "Chrome") as chrome:
            chrome.return_value.send.side_effect = slow
            record = app_run.run(folder, "chrome", read_prior_art=False)
            self.assertEqual(record["browser"], "Chrome/test")
            self.assertEqual(record["result"], "failed")
            self.assertIn("Target.createTarget", record["why"])
            chrome.return_value.close.assert_called_once()

    def test_the_shared_cases(self):
        for text, out in RUN_OUT_CASES:
            self.assertEqual(app_run.run_out(text), out, repr(text))

    def test_the_self_test(self):
        self.assertEqual(app_run.self_test(), 0)

    def test_hash_leaves_app_out_out(self):
        files = [{"path": "index.html", "sha256": "a" * 64}]
        with_out = files + [{"path": "fixtures/x/app.out", "sha256": "b" * 64}]
        self.assertEqual(app_run.app_hash(files), app_run.app_hash(with_out))

    def test_a_page_never_reaches_fixtures_or_test(self):
        served = app_run.page_files([{"path": "index.html", "data": b"i"}, {"path": "fixtures/good/cli.out", "data": b"x"},
                                     {"path": "test/a.txt", "data": b"t"}, {"path": "testing.js", "data": b"j"}])
        self.assertEqual(sorted(served), ["index.html", "testing.js"])


class Record(unittest.TestCase):
    def raw(self, **over):
        raw = {"app_hash": "d" * 64, "result": "ran", "browser": "HeadlessChrome/148",
               "fixtures": [{"fixture": "fixtures/good", "out": "ok\n", "out_sha256": sha("ok\n"), "why": None}],
               "prior_art": [{"url": "https://example.com/a", "status": 200}]}
        raw.update(over)
        return raw

    def test_a_good_run_reads_as_core_reads_it(self):
        r = app_run.record_of(self.raw(), ENV, NOW)
        self.assertEqual(r["result"], "ran")
        self.assertEqual((r["app"], r["reviewer"], r["reviewer_owner"], r["at"]), ("632-card-check", 864, "0x" + "b" * 40, "2026-12-05T04:05:06Z"))
        self.assertEqual(r["fixtures"][0]["out_sha256"], sha("ok\n"))
        self.assertEqual(r["kind"], "hive.app-run.v1")

    def test_the_run_job_cannot_claim_what_it_did_not_show(self):
        # A hash the run claimed is recomputed; an output not shaped as app.out is dropped; the result follows the outputs.
        r = app_run.record_of(self.raw(fixtures=[{"fixture": "fixtures/good", "out": "ok", "out_sha256": sha("ok"), "why": None}],
                                       result="ran"), ENV, NOW)
        self.assertEqual((r["result"], r["fixtures"][0]["out"], r["fixtures"][0]["why"]), ("failed", None, "no-output"))
        r = app_run.record_of(self.raw(fixtures=[{"fixture": "fixtures/good", "out": "ok\n", "out_sha256": "0" * 64}]), ENV, NOW)
        self.assertEqual(r["fixtures"][0]["out_sha256"], sha("ok\n"))
        r = app_run.record_of(self.raw(fixtures=[{"fixture": "../etc", "out": "ok\n"}]), ENV, NOW)
        self.assertEqual((r["result"], r["fixtures"]), ("failed", []))
        r = app_run.record_of(self.raw(fixtures=[{"fixture": "fixtures/good", "out": "\ud800\n"}]), ENV, NOW)
        self.assertIsNone(r["fixtures"][0]["out"], "a lone surrogate is not text")
        r = app_run.record_of(self.raw(app_hash="nope"), ENV, NOW)
        self.assertEqual(r["result"], "failed")
        r = app_run.record_of(self.raw(fixtures=[{"fixture": "fixtures/good", "out": "x" * app_run.OUT_MAX + "\n"}]), ENV, NOW)
        self.assertIsNone(r["fixtures"][0]["out"], "past the cap")
        r = app_run.record_of(self.raw(prior_art=[{"url": "http://plain.example", "status": 200}, {"url": "https://a.example", "status": True}]), ENV, NOW)
        self.assertEqual(r["prior_art"], [{"url": "https://a.example", "status": None}])
        r = app_run.record_of("not a dict", ENV, NOW)
        self.assertEqual((r["result"], r["fixtures"], r["app_hash"]), ("failed", [], None))

    def test_who_asked_comes_from_the_dispatch_and_must_be_well_formed(self):
        for key, bad in [("APP", "632_card"), ("COMMIT", "abc"), ("REVIEWER", "0"), ("REVIEWER", "8a"),
                         ("REVIEWER_OWNER", "0x12"), ("BUILDER_OWNER", ""), ("RUN_URL", "https://example.com/actions/runs/1")]:
            with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                app_run.record_of(self.raw(), dict(ENV, **{key: bad}), NOW)
        r = app_run.record_of(self.raw(app="999-other", reviewer=1), ENV, NOW)
        self.assertEqual((r["app"], r["reviewer"]), ("632-card-check", 864), "the run file never names who asked")

    def test_record_command_writes_the_file(self):
        d = tempfile.mkdtemp()
        try:
            src, dst = os.path.join(d, "run.json"), os.path.join(d, "app-runs", "632-card-check.json")
            pathlib.Path(src).write_text(json.dumps(self.raw()))
            old = {k: os.environ.get(k) for k in ENV}
            os.environ.update(ENV)
            try:
                self.assertEqual(app_run.main(["record", src, "--out", dst]), 0)
                self.assertEqual(json.loads(pathlib.Path(dst).read_text())["result"], "ran")
                os.environ["COMMIT"] = "x"
                self.assertEqual(app_run.main(["record", src, "--out", dst]), 2)
            finally:
                for k, v in old.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        finally:
            shutil.rmtree(d, ignore_errors=True)


CHROME = os.environ.get("APP_RUN_CHROME") or app_run.find_chrome()


@unittest.skipUnless(CHROME or os.environ.get("APP_RUN_NEED_CHROME") == "1", "no Chrome on this machine")
class RealRun(unittest.TestCase):
    def run_app(self, files):
        self.assertTrue(CHROME, "APP_RUN_NEED_CHROME=1 and no Chrome found")
        d = app_folder(files)
        try:
            return app_run.run(d, CHROME, read_prior_art=False)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_hive_app_run_and_an_outside_script_file(self):
        r = self.run_app({"agent-app.json": MANIFEST, "fixtures/good/input.txt": "license: MIT\n",
                          "fixtures/bad/input.txt": "title: x\n",
                          "index.html": '<!doctype html><script src="check.js"></script>',
                          "check.js": "window.hiveAppRun = (t) => /license:/.test(t) ? 'ok' : 'missing: license';"})
        self.assertEqual(r["result"], "ran", r)
        self.assertEqual([f["out"] for f in r["fixtures"]], ["ok\n", "missing: license\n"])
        self.assertTrue(r["browser"])

    def test_the_input_run_out_contract(self):
        r = self.run_app({"agent-app.json": MANIFEST, "fixtures/good/input.txt": "a b c", "fixtures/bad/input.txt": "",
                          "index.html": '<textarea id="input"></textarea><button id="run">Run</button><pre id="out"></pre>'
                                        '<script>document.getElementById("run").onclick = () => { const t = document.getElementById("input").value;'
                                        ' setTimeout(() => { document.getElementById("out").textContent = t.split(" ").length + " words"; }, 30); };</script>'})
        self.assertEqual([f["out"] for f in r["fixtures"]], ["3 words\n", "1 words\n"], r)

    def test_a_page_that_needs_the_network_fails(self):
        r = self.run_app({"agent-app.json": MANIFEST, "fixtures/good/input.txt": "x", "fixtures/bad/input.txt": "y",
                          "index.html": "<script>window.hiveAppRun = async () => (await fetch('https://example.com/')).status;</script>"})
        self.assertEqual(r["result"], "failed")
        self.assertTrue(all(f["out"] is None and f["why"].startswith("error") for f in r["fixtures"]), r)

    def test_a_fixture_is_not_served_to_the_page(self):
        r = self.run_app({"agent-app.json": MANIFEST, "fixtures/good/input.txt": "x", "fixtures/good/cli.out": "secret\n",
                          "fixtures/bad/input.txt": "y",
                          "index.html": "<script>window.hiveAppRun = async () => (await fetch('/fixtures/good/cli.out')).status;</script>"})
        self.assertEqual([f["out"] for f in r["fixtures"]], ["404\n", "404\n"], r)

    def test_a_page_without_a_run_contract_says_so(self):
        r = self.run_app({"agent-app.json": MANIFEST, "fixtures/good/input.txt": "x", "fixtures/bad/input.txt": "y",
                          "index.html": "<p>nothing to press</p>"})
        self.assertEqual(r["result"], "failed")
        self.assertTrue(r["fixtures"][0]["why"].startswith("no-run-contract"), r)


if __name__ == "__main__":
    unittest.main()
