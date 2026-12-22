"""Guard 320 (30 Nov 2026 dev update, row 135, section 81.1): no check ever fails open.

1. The TLS-off lint finds verify=False, CERT_NONE, check_hostname=False, rejectUnauthorized: false and
   NODE_TLS_REJECT_UNAUTHORIZED=0 in code and config, leaves test fixtures and prose alone, and reads a repository the
   same way as a folder and as the GitHub tarball host-checks fetches (fixtures/fail-closed/tree). This repository
   itself is clean.
2. Every outbound HTTP helper in scripts/ is pointed at a certificate that does not verify (a mocked opener raising
   ssl.SSLCertVerificationError): each makes exactly one request, passes no SSL context of its own, and never asks again,
   so a bad certificate can never be retried weaker (nanobot's GHSA-mxwj-93g9-cc5r shape). A helper added to scripts/
   that calls urllib and is not in the table below fails test_every_helper_is_in_the_table.

  python3 -m unittest discover -s tests -p 'test_fail_closed.py'
"""
import ast
import glob
import importlib
import io
import os
import ssl
import sys
import tarfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import fail_closed as fc  # noqa: E402

TREE = os.path.join(ROOT, "fixtures", "fail-closed", "tree")
WANT = [
    (".env.example:1", "node_tls_reject_unauthorized_0"),
    (".github/workflows/deploy.yml:5", "node_tls_reject_unauthorized_0"),
    (".github/workflows/deploy.yml:7", "curl_insecure"),
    ("src/agent.js:2", "reject_unauthorized_false"),
    ("src/agent.js:3", "reject_unauthorized_false"),
    ("src/agent.js:4", "node_tls_reject_unauthorized_0"),
    ("src/client.py:9", "verify_false"),
    ("src/client.py:14", "check_hostname_false"),
    ("src/client.py:15", "cert_none"),
]


def tarball(root, top="HivemindOS-Agents-demo-abc1234"):
    """The tree as GitHub's /tarball answer: gzip, every path under one top folder."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(root, arcname=top)
    buf.seek(0)
    return buf


class Lint(unittest.TestCase):
    def test_the_fixture_tree_as_a_folder(self):
        self.assertEqual(sorted(fc.lint_tree(TREE)), sorted(WANT))

    def test_the_fixture_tree_as_a_github_tarball(self):
        hits, files, read = fc.lint_archive("o/demo", tarball(TREE))
        self.assertEqual(sorted(hits), sorted((f"o/demo/{w}", n) for w, n in WANT))
        self.assertEqual((files, read), (8, 4))

    def test_fixtures_tests_and_prose_are_left_alone(self):
        where = {w.split(":")[0] for w, _ in fc.lint_tree(TREE)}
        for skipped in ("tests/test_client.py", "fixtures/bad_cert.js", "src/client.test.ts", "docs/SECURITY.md"):
            self.assertNotIn(skipped, where)

    def test_this_repository_is_clean(self):
        self.assertEqual(fc.lint_tree(ROOT), [])

    def test_an_archive_over_its_cap_is_unread(self):
        with self.assertRaises(ValueError):
            fc.lint_archive("o/demo", tarball(TREE), limit=64)

    def test_the_cli_exits_1_on_a_hit_and_0_on_this_repository(self):
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(fc.main(["--lint", TREE]), 1)
            self.assertEqual(fc.main(["--lint", os.path.join(ROOT, "scripts")]), 0)
            self.assertEqual(fc.main(["--lint", os.path.join(ROOT, "no-such-folder")]), 2)


class Org(unittest.TestCase):
    LISTING = '[{"full_name": "o/dirty", "default_branch": "main"}, {"full_name": "o/clean", "default_branch": "trunk"}]'

    def listing(self, body):
        return lambda url, token=None: (200, {}, body)

    def test_every_listed_repository_is_read_on_its_default_branch(self):
        asked = []

        def archive(repo, ref, token):
            asked.append((repo, ref))
            return tarball(TREE) if repo == "o/dirty" else tarball(os.path.join(TREE, "docs"))
        hits, unread, archived, counts = fc.lint_org("o", get=self.listing(self.LISTING), archive=archive)
        self.assertEqual(asked, [("o/dirty", "main"), ("o/clean", "trunk")])
        self.assertEqual(len(hits), len(WANT))
        self.assertTrue(all(w.startswith("o/dirty/") for w, _ in hits))
        self.assertEqual((unread, archived, counts["o/clean"]), ([], [], [1, 0]))

    def test_an_unreadable_or_empty_archive_is_never_clean(self):
        def archive(repo, ref, token):
            if repo == "o/dirty":
                raise urllib.error.HTTPError("u", 502, "bad gateway", {}, None)
            empty = io.BytesIO()
            with tarfile.open(fileobj=empty, mode="w:gz"):
                pass
            empty.seek(0)
            return empty
        hits, unread, _, _ = fc.lint_org("o", get=self.listing(self.LISTING), archive=archive)
        self.assertEqual(hits, [])
        self.assertEqual(unread, ["o/dirty@main archive (HTTP 502)", "o/clean@trunk archive (no file in it)"])

    def test_a_bad_certificate_on_the_archive_is_unread_and_not_retried(self):
        calls = []

        def archive(repo, ref, token):
            calls.append(repo)
            raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
        _, unread, _, _ = fc.lint_org("o", get=self.listing(self.LISTING), archive=archive)
        self.assertEqual(calls, ["o/dirty", "o/clean"])
        self.assertEqual(unread, ["o/dirty@main archive (certificate did not verify)",
                                  "o/clean@trunk archive (certificate did not verify)"])

    def test_an_empty_listing_is_unread(self):
        hits, unread, _, _ = fc.lint_org("o", get=self.listing("[]"), archive=lambda *a: self.fail("no archive"))
        self.assertEqual((hits, len(unread)), ([], 1))

    def test_the_token_rides_the_api_request_only(self):
        seen = []

        def fake(req, timeout=None, **kw):
            seen.append(req)
            raise urllib.error.URLError("stop")
        with mock.patch("urllib.request.urlopen", fake), self.assertRaises(urllib.error.URLError):
            fc.open_archive("o/r", "main", "t0ken")
        self.assertEqual(seen[0].unredirected_hdrs.get("Authorization"), "Bearer t0ken")
        self.assertNotIn("Authorization", seen[0].headers)


def cert_error():
    return urllib.error.URLError(ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"))


U = "https://bad-cert.example.invalid/x.json"
PKG = {"ecosystem": "npm", "name": "left-pad"}
# Every outbound HTTP helper in scripts/: (module, call, what it is). The call gets the imported module.
HELPERS = [
    ("advisory_watch", lambda m: m.scan(__import__("datetime").datetime(2026, 11, 30, tzinfo=__import__("datetime").timezone.utc), ["o/r"]), "scan (security_hygiene.fetch)"),
    ("bazaar_weekly", lambda m: m.http_get(U), "http_get"),
    ("bazaar_weekly", lambda m: m.get_json_200(m.http_get, lambda s: None, U), "get_json_200 (retries twice on other errors)"),
    ("bazaar_weekly", lambda m: m.inspect_one({"inspect": {"url": U}}, "https://a.example/", m.http_get, lambda s: None,
                                              type("P", (), {"wait": lambda self: None})()), "inspect_one (retries on other errors)"),
    ("claim_watch", lambda m: m.get(U), "get"),
    ("claim_watch", lambda m: m.rpc_call({"jsonrpc": "2.0"}), "rpc_call"),
    ("claim_watch", lambda m: m.read_body_or_slowed(U), "read_body_or_slowed"),
    ("claim_watch", lambda m: m.probe(U, "GET"), "probe"),
    ("claim_watch", lambda m: m.osv_mal_of(PKG), "osv_mal_of (pages)"),
    ("claim_watch", lambda m: m.ghsa_malware_of(PKG), "ghsa_malware_of"),
    ("cross_rerun_intake", lambda m: m.ByteReader(token="t").zip(U), "ByteReader.zip"),
    ("fail_closed", lambda m: m.open_archive("o/r", "main"), "open_archive"),
    ("feed_freshness", lambda m: m.read_feed(U), "read_feed"),
    ("fixture_pins", lambda m: m.fetch(U), "fetch (guard 412's keyless re-read of a pin; a failure is unknown, never a value)"),
    ("health_hb062", lambda m: m.load("547"), "load"),
    ("health_lessons", lambda m: m.fetch(U), "fetch (B-05r1's health and LESSONS reads)"),
    ("holder_wording", lambda m: m.read_org("o"), "read_org (guard 335's org listing)"),
    ("kept_rules", lambda m: m.fetcher()("o", "547", "f.json"), "fetcher"),
    ("lab_preseed", lambda m: m.http_read(U), "http_read (guards 438, 439 and 444; an unread page reads as not read and fails the check)"),
    ("lab_snapshot", lambda m: m.http_read(U), "http_read (row 210 snapshot; an unread file writes nothing)"),
    ("launch_fix_guards", lambda m: m.get(U), "get"),
    ("launch_quotes", lambda m: m.read_list(U), "read_list"),
    ("launch_quotes", lambda m: m.rpc_caller(U)("0x" + "0" * 40, "0x"), "rpc_caller"),
    ("lift_run", lambda m: m.rpc_call(U, "eth_call", []), "rpc_call"),
    ("lift_run", lambda m: m.gateway_chat(U, "k")({"messages": []}), "gateway_chat"),
    ("link_registry", lambda m: m.fetch(U), "fetch (HEAD, then GET on other answers)"),
    ("opportunities_48h", lambda m: m.fetch("547"), "fetch"),
    ("opportunities_hb060", lambda m: m.fetch(U), "fetch"),
    ("opportunities_two_authors", lambda m: m.main(["547"]), "main (one agent's OPPORTUNITIES.md; unread on a bad certificate)"),
    ("outside_batch", lambda m: m.Reader(token="t").get(U), "Reader.get"),
    ("outside_bodies", lambda m: m.get(U), "get"),
    ("paused_commits", lambda m: m.read_health("86", None), "read_health (guard 127's health files)"),
    ("repair_receipts", lambda m: m.read_health("547"), "read_health"),
    ("repeat_guard", lambda m: m.read_health("547"), "read_health"),
    ("rule_lifecycle", lambda m: m.main(["--shadow", os.path.join(ROOT, "shadow.json")]), "main (the rule map)"),
    ("rule_map_check", lambda m: m.fetch("o/r", "f.json"), "fetch"),
    ("security_hygiene", lambda m: m.fetch(U, "t"), "fetch"),
    ("shared_lists_fresh", lambda m: m.read("leads/leads.json", None), "read (an unread list is exit 2, never a pass)"),
    ("skill_install_check", lambda m: m.live_fetch(U), "live_fetch (a registry)"),
    ("skill_install_check", lambda m: m.live_text(U), "live_text (a pinned procedure)"),
    ("source_match", lambda m: m.get_json(U), "get_json"),
    ("twigpine_mirror", lambda m: m.http_get(U), "http_get"),
    ("twigpine_mirror", lambda m: m.get_json(m.http_get, U), "get_json (retries 5xx and no answer)"),
    ("verify_claims", lambda m: m.load("https://raw.githubusercontent.com/o/r/main/b.json"), "load"),
    ("verify_sources", lambda m: m.fetch(U), "fetch"),
    ("work_days", lambda m: m.http_read(U), "http_read (ID 16; an unread day file is a note, never a match)"),
    ("workflow_replay", lambda m: m.get(U), "get"),
    ("x402_encoded_paths", lambda m: m.send_live("get", U), "send_live"),
    ("x402_encoded_paths", lambda m: m.main(["--openapi", U]), "main (openapi.json)"),
    ("repair_heal", lambda m: m.fetch(U), "fetch (rows 189-197 host check)"),
    ("anchor_senders", lambda m: m.fetch(U), "fetch (ID 17's L2 manifests)"),
    ("anchor_senders", lambda m: m.rpc("eth_blockNumber", []), "rpc (retries other errors and a second RPC; never after a certificate failure)"),
    ("host_sig", lambda m: m.fetch(U), "fetch (ID 14, Q199 and row 215 reads)"),
    ("identity_file", lambda m: m.fetch_json(U), "fetch_json (B-64a's role-word table and coin identity record)"),
    ("locked_core", lambda m: m.fetch_json(U), "fetch_json (B-64b's /log and spend readout)"),
    ("locked_core", lambda m: m.http_status(U), "http_status (B-64b's link answers; a certificate failure is no 200)"),
    ("outside_safeguards", lambda m: m.load(U), "load (HB-084's safeguard list; an unread list is a STOP)"),
    ("app_run", lambda m: m.prior_art({"prior_art": [{"url": U}]}), "prior_art (status only; an unread page is no status)"),
]


class NoWeakerRetry(unittest.TestCase):
    """A certificate that does not verify: one request, no SSL context of the helper's own, no second request."""

    def run_helper(self, name, call):
        calls = []

        def refuse(req, *args, **kwargs):
            calls.append((getattr(req, "full_url", req), kwargs.get("context"), kwargs.get("cafile")))
            raise cert_error()

        def open_refused(self_, req, *args, **kwargs):
            return refuse(req, *args, **kwargs)
        module = importlib.import_module(name)
        with mock.patch("urllib.request.urlopen", refuse), \
                mock.patch.object(urllib.request.OpenerDirector, "open", open_refused), \
                mock.patch("time.sleep", lambda s: None), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            try:
                call(module)
            except (Exception, SystemExit):
                pass  # a hard failure is what is wanted; what matters is how many requests went out
        return calls

    def test_one_request_and_never_a_weaker_one(self):
        for name, call, what in HELPERS:
            with self.subTest(helper=f"{name}.{what}"):
                calls = self.run_helper(name, call)
                if name == "advisory_watch":
                    # The scan makes its one reviewed-feed request and stops: no escalation reads on an unread feed.
                    self.assertEqual(len(calls), 1, calls)
                else:
                    self.assertEqual(len(calls), 1, f"{name}.{what} sent {len(calls)} requests after a certificate failure")
                for _, context, cafile in calls:
                    self.assertIsNone(cafile)
                    if context is not None:  # none passes one today; if one ever does, it must still verify
                        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                        self.assertTrue(context.check_hostname)

    def test_the_helpers_report_the_failure(self):
        with mock.patch("urllib.request.urlopen", lambda *a, **k: (_ for _ in ()).throw(cert_error())), \
                mock.patch("time.sleep", lambda s: None):
            twig = importlib.import_module("twigpine_mirror")
            with self.assertRaises(twig.Stop):
                twig.get_json(twig.http_get, U)
            bazaar = importlib.import_module("bazaar_weekly")
            with self.assertRaisesRegex(bazaar.Incomplete, "certificate did not verify"):
                bazaar.get_json_200(bazaar.http_get, lambda s: None, U)
            self.assertEqual(importlib.import_module("link_registry").fetch(U)[3], "certificate did not verify")

    def test_every_helper_is_in_the_table(self):
        """Any function in scripts/ that calls urllib.request.urlopen or an opener's open must be listed above."""
        listed = {name for name, _, _ in HELPERS}
        missing = []
        for path in sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py"))):
            src = open(path).read()
            if "urlopen(" not in src and "build_opener(" not in src:
                continue
            name = os.path.basename(path)[:-3]
            if name not in listed:
                missing.append(name)
        self.assertEqual(missing, [], "scripts with an HTTP helper the bad-certificate test does not cover")

    def test_no_script_builds_its_own_ssl_context(self):
        for path in sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py"))):
            tree = ast.parse(open(path).read())
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg in ("context", "cafile", "capath", "cadefault"):
                    self.fail(f"{os.path.relpath(path, ROOT)}:{node.value.lineno} passes {node.arg}= to an HTTP call")
                if isinstance(node, ast.Attribute) and node.attr in ("SSLContext", "create_default_context", "_create_unverified_context"):
                    self.fail(f"{os.path.relpath(path, ROOT)}:{node.lineno} builds an SSL context")


if __name__ == "__main__":
    unittest.main()
