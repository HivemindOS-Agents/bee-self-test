"""B-59 / HB-021: the Twigpine mirror's checks, on canned node answers. No network, no key of any real repository."""
import base64, copy, hashlib, json, os, shutil, stat, subprocess, sys, tempfile, unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import twigpine_mirror as t  # noqa: E402

FIXTURE = os.path.join(ROOT, "fixtures", "twigpine-mirror", "mirrors.json")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "twigpine-mirror.yml")


def sign(seed, message):
    """RFC 8032 signing, for canned certificates only (the script itself never signs)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    public = t._compress(t._mul(a, t._G))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % t._Q
    R = t._compress(t._mul(r, t._G))
    k = int.from_bytes(hashlib.sha512(R + public + message).digest(), "little") % t._Q
    return R + int.to_bytes((r + k * a) % t._Q, 32, "little")


NODE_SEED = bytes(range(32))
NODE_DID = t.did_from_public(t.ed25519_public(NODE_SEED))
REPO_SEED = bytes(range(1, 33))
REPO_DID = t.did_from_public(t.ed25519_public(REPO_SEED))
OTHER_DID = t.did_from_public(t.ed25519_public(bytes(range(2, 34))))
SHA = "a" * 40
OLD = "b" * 40


def cert(new=SHA, pusher=REPO_DID, node_seed=NODE_SEED, at="2026-11-28T00:00:00+00:00", ref="refs/heads/main"):
    c = {"id": "c" * 64, "repo_id": "r-1", "ref_name": ref, "old_sha": OLD, "new_sha": new, "pusher_did": pusher,
         "node_did": NODE_DID, "issued_at": at, "version": 1}
    c["signature"] = base64.urlsafe_b64encode(sign(node_seed, t.cert_payload(c))).decode().rstrip("=")
    return c


def fixture(did=REPO_DID):
    return {"node": "https://node.example", "nodeDid": NODE_DID, "githubOrg": "HivemindOS-Agents", "branch": "main",
            "repos": [{"github": "hivepunk-1", "twigpine": "hivepunk-1", "seedName": "TWIGPINE_SEED_HIVEPUNK_1",
                       "did": did}]}


class Node:
    """A canned node: path -> (status, body)."""

    def __init__(self, routes):
        self.routes = routes
        self.seen = []

    def __call__(self, url):
        self.seen.append(url)
        path = url.split("https://node.example", 1)[1]
        for key, answer in self.routes.items():
            if path == key or path.startswith(key + "?"):
                status, body = answer
                return status, json.dumps(body).encode()
        return 404, b"{}"


def node(protected=("main",), owner=REPO_DID, certs=None, repo_status=200, version="0.8.1", did=NODE_DID):
    base = f"/api/v1/repos/{REPO_DID}/hivepunk-1"
    return Node({"/": (200, {"did": did, "version": version}),
                 base: (repo_status, {"owner_did": owner}),
                 base + "/branches/protected": (200, {"protected_branches": list(protected)}),
                 base + "/certs": (200, {"certificates": certs if certs is not None else [cert()]})})


class Crypto(unittest.TestCase):
    def test_self_test(self):
        self.assertEqual(t.self_test(os.path.join(ROOT, "fixtures", "twigpine-mirror")), [])

    def test_canned_certificate_verifies_and_tampering_does_not(self):
        self.assertIsNone(t.verify_cert(cert(), NODE_DID))
        bad = dict(cert(), new_sha="0" * 40)
        self.assertIn("does not verify", t.verify_cert(bad, NODE_DID))
        self.assertIn("not the pinned", t.verify_cert(cert(), OTHER_DID))
        self.assertIn("version", t.verify_cert(dict(cert(), version=2), NODE_DID))
        self.assertIn("no signature", t.verify_cert({k: v for k, v in cert().items() if k != "signature"}, NODE_DID))

    def test_a_certificate_signed_by_another_key_claiming_the_node(self):
        self.assertIn("does not verify", t.verify_cert(cert(node_seed=REPO_SEED), NODE_DID))

    def test_pem_is_pkcs8_that_openssl_reads_as_the_same_key(self):
        if not shutil.which("openssl"):
            self.skipTest("no openssl")
        p = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=t.seed_pem(REPO_SEED).encode(),
                           capture_output=True)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout[-32:], t.ed25519_public(REPO_SEED))

    def test_did_key_rejects_other_methods(self):
        for bad in ("did:web:example.com", "did:key:zQ3s", "", None):
            with self.assertRaises(ValueError):
                t.public_from_did(bad)


class Fixture(unittest.TestCase):
    def test_committed_list_is_sound(self):
        fx = t.load_fixture(FIXTURE)
        self.assertEqual({r["github"] for r in fx["repos"]},
                         {"hivepunk-547", "hivepunk-632", "hivepunk-1071", "hivepunk-86", "hivepunk-667", "datacard-lint"})
        self.assertTrue(all(r.get("did") for r in fx["repos"]), "every repository has its own did:key")

    def test_committed_list_holds_no_secret(self):
        raw = open(FIXTURE).read()
        self.assertNotIn("PRIVATE KEY", raw)
        self.assertFalse([k for r in json.loads(raw)["repos"] for k in r if k not in ("github", "twigpine", "seedName", "did")])

    def test_a_shared_key_is_refused(self):
        fx = fixture()
        fx["repos"].append(dict(fx["repos"][0], github="hivepunk-2", twigpine="hivepunk-2", seedName="TWIGPINE_SEED_HIVEPUNK_2"))
        self.assertTrue(any("shared" in b for b in t.check_fixture(fx)))

    def test_a_shared_seed_name_is_refused(self):
        fx = fixture()
        fx["repos"].append(dict(fx["repos"][0], github="hivepunk-2", twigpine="hivepunk-2", did=OTHER_DID))
        self.assertTrue(any("seedName is shared" in b for b in t.check_fixture(fx)))

    def test_the_node_key_as_a_repo_key_is_refused(self):
        self.assertTrue(any("node's DID" in b for b in t.check_fixture(fixture(did=NODE_DID))))

    def test_only_main_and_https(self):
        fx = dict(fixture(), branch="dev", node="http://node.example")
        bad = t.check_fixture(fx)
        self.assertTrue(any("branch" in b for b in bad) and any("https" in b for b in bad))

    def test_empty_and_unparseable_lists_stop(self):
        d = os.path.join(ROOT, "fixtures", "twigpine-mirror")
        for text in ("", "{not json", "[]"):
            path = os.path.join(d, "_tmp_list.json")
            try:
                with open(path, "w") as f:
                    f.write(text)
                with self.assertRaises(t.Stop):
                    t.load_fixture(path)
            finally:
                os.remove(path)


class Gate(unittest.TestCase):
    def test_protected_main_passes(self):
        g = t.gate(fixture(), node())
        self.assertEqual(g["repos"][0]["state"], "protected")
        self.assertEqual(g["passes"], ["hivepunk-1"])
        self.assertTrue(g["nodeState"]["ownerPushDefaultOn"])
        self.assertEqual(g["nodeState"]["operatorOwnerPushSetting"], t.NOT_READ)

    def test_unprotected_main_does_not_pass_even_on_a_v0_8_node(self):
        g = t.gate(fixture(), node(protected=()))
        self.assertEqual(g["repos"][0]["state"], "unprotected")
        self.assertEqual(g["passes"], [])

    def test_a_node_answering_with_another_did_passes_nothing(self):
        g = t.gate(fixture(), node(did=OTHER_DID))
        self.assertFalse(g["nodeState"]["didMatchesPin"])
        self.assertEqual(g["passes"], [])

    def test_old_node_version_is_said(self):
        self.assertFalse(t.gate(fixture(), node(version="0.7.1"))["nodeState"]["ownerPushDefaultOn"])

    def test_missing_wrong_owner_and_unreadable(self):
        self.assertEqual(t.gate(fixture(), node(repo_status=404))["repos"][0]["state"], "not-bootstrapped")
        self.assertEqual(t.gate(fixture(), node(owner=OTHER_DID))["repos"][0]["state"], "wrong-owner")
        self.assertEqual(t.gate(fixture(), node(repo_status=403))["repos"][0]["state"], t.NOT_READ)
        self.assertEqual(t.gate(fixture(did=None), node())["repos"][0]["state"], "no-key")


class Check(unittest.TestCase):
    def run_check(self, n, sha=SHA):
        return t.check(fixture(), n, ls_remote=lambda r: sha)

    def test_in_sync(self):
        rep = self.run_check(node())
        self.assertEqual(rep["repos"][0]["state"], "in-sync")
        self.assertEqual(t.check_exit(rep, expect_live=True), t.EXIT_OK)

    def test_behind_fails_only_when_live_is_expected(self):
        rep = self.run_check(node(certs=[cert(new=OLD)]))
        self.assertEqual(rep["repos"][0]["state"], "behind")
        self.assertEqual(t.check_exit(rep, expect_live=False), t.EXIT_OK)
        self.assertEqual(t.check_exit(rep, expect_live=True), t.EXIT_FAIL)

    def test_latest_certificate_is_the_one_read(self):
        older, newer = cert(new=OLD, at="2026-11-27T00:00:00+00:00"), cert(at="2026-11-28T00:00:00+00:00")
        self.assertEqual(self.run_check(node(certs=[newer, older]))["repos"][0]["state"], "in-sync")
        self.assertEqual(self.run_check(node(certs=[older, newer]))["repos"][0]["state"], "in-sync")

    def test_other_branches_are_not_main(self):
        rep = self.run_check(node(certs=[cert(ref="refs/heads/dev")]))
        self.assertEqual(rep["repos"][0]["state"], "no-certificate")

    def test_a_push_by_another_did_fails(self):
        rep = self.run_check(node(certs=[cert(pusher=OTHER_DID)]))
        self.assertEqual(rep["repos"][0]["state"], "foreign-pusher")
        self.assertEqual(t.check_exit(rep, expect_live=False), t.EXIT_FAIL)

    def test_a_forged_certificate_fails(self):
        forged = dict(cert(), new_sha=SHA.replace("a", "c"))
        rep = self.run_check(node(certs=[forged]), sha=forged["new_sha"])
        self.assertEqual(rep["repos"][0]["state"], "bad-certificate")
        self.assertEqual(t.check_exit(rep, expect_live=False), t.EXIT_FAIL)

    def test_unread_github_is_not_a_pass(self):
        rep = self.run_check(node(), sha=None)
        self.assertEqual(rep["repos"][0]["state"], t.NOT_READ)
        self.assertEqual(t.check_exit(rep, expect_live=False), t.EXIT_STOP)

    def test_not_bootstrapped_is_fine_while_inert_and_fails_when_live(self):
        rep = self.run_check(node(repo_status=404))
        self.assertEqual(t.check_exit(rep, expect_live=False), t.EXIT_OK)
        self.assertEqual(t.check_exit(rep, expect_live=True), t.EXIT_FAIL)


class PushRefusals(unittest.TestCase):
    def setUp(self):
        self.saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def test_inert_without_the_switch(self):
        os.environ.pop(t.SWITCH, None)
        with self.assertRaisesRegex(t.Stop, "inert"):
            t.push(fixture(), "hivepunk-1", node())

    def test_refused_when_main_is_unprotected(self):
        os.environ[t.SWITCH] = "on"
        with self.assertRaisesRegex(t.Stop, "unprotected"):
            t.push(fixture(), "hivepunk-1", node(protected=()))

    def test_refused_when_the_node_is_not_the_pinned_one(self):
        os.environ[t.SWITCH] = "on"
        with self.assertRaisesRegex(t.Stop, "pinned DID"):
            t.push(fixture(), "hivepunk-1", node(did=OTHER_DID))

    def test_a_seed_for_another_repository_is_refused(self):
        os.environ[t.SWITCH] = "on"
        os.environ["TWIGPINE_SEED_HIVEPUNK_1"] = base64.urlsafe_b64encode(bytes(range(2, 34))).decode()
        with self.assertRaisesRegex(t.Stop, "not the key of"):
            t.push(fixture(), "hivepunk-1", node())

    def test_unset_and_unparseable_seeds_stop(self):
        r = fixture()["repos"][0]
        for value in ("", "  ", "!!!", base64.urlsafe_b64encode(b"short").decode()):
            os.environ["TWIGPINE_SEED_HIVEPUNK_1"] = value
            with self.assertRaises(t.Stop):
                t.load_seed(r)

    def test_the_right_seed_loads(self):
        os.environ["TWIGPINE_SEED_HIVEPUNK_1"] = base64.urlsafe_b64encode(REPO_SEED).decode().rstrip("=")
        self.assertEqual(t.load_seed(fixture()["repos"][0]), REPO_SEED)

    def test_children_never_get_a_seed_or_an_old_key_path(self):
        os.environ.update({"TWIGPINE_SEED_X": "s", "GITLAWB_KEY": "/k", "TWIGPINE_KEY": "/k", "KEEP": "1"})
        env = t.child_env()
        self.assertFalse([k for k in env if k.startswith(("TWIGPINE_SEED_", "GITLAWB_")) or k == "TWIGPINE_KEY"])
        self.assertEqual(env["KEEP"], "1")

    def test_bootstrap_is_a_dry_run_without_yes_and_the_switch(self):
        os.environ.pop(t.SWITCH, None)
        out = t.bootstrap(fixture(), "hivepunk-1", yes=True)
        self.assertFalse(out["ran"])
        self.assertTrue(any("protect set main" in step for step in out["plan"]))


    def test_attended_refuses_without_a_terminal(self):
        with self.assertRaises(t.Stop):
            t.bootstrap_attended(fixture(), "hivepunk-1", tty=False)

    def test_attended_runs_only_the_steps_the_node_lacks_and_reads_back(self):
        os.environ["TWIGPINE_SEED_HIVEPUNK_1"] = base64.urlsafe_b64encode(REPO_SEED).decode().rstrip("=")
        fx = fixture()
        r = fx["repos"][0]
        state = {"agent": 200, "repo": 404, "protected": []}

        def get(url):
            if "/api/v1/agents/" in url:
                return state["agent"], b"{}"
            if url.endswith("/branches/protected"):
                return 200, json.dumps({"protected_branches": state["protected"]}).encode()
            if state["repo"] == 404:
                return 404, b"{}"
            return 200, json.dumps({"owner_did": r["did"]}).encode()

        ran = []

        def run(cmd, env=None, timeout=None):
            ran.append(" ".join(cmd[:3]))
            if cmd[1] == "repo":
                state["repo"] = 200
            if cmd[1] == "protect":
                state["protected"] = [fx["branch"]]
            return subprocess.CompletedProcess(cmd, 0)

        real = t.run_quiet
        t.run_quiet = lambda cmd, env, cwd=None, timeout=300: (0, r["did"])
        try:
            out = t.bootstrap_attended(fx, "hivepunk-1", get=get, run=run, tty=True)
        finally:
            t.run_quiet = real
        self.assertEqual(ran, ["gl repo create", "gl protect set"])
        self.assertEqual((out["state"], out["registered"], out["left"]), ("protected", True, []))

class Identity(unittest.TestCase):
    def test_pem_is_0600_in_a_0700_folder_and_gone_after(self):
        with t.Identity(REPO_SEED) as ident:
            self.assertEqual(stat.S_IMODE(os.stat(ident.pem).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(ident.dir).st_mode), 0o700)
            path, folder = ident.pem, ident.dir
        self.assertFalse(os.path.exists(path) or os.path.exists(folder))


class Receipt(unittest.TestCase):
    def test_receipt_links_the_sha_to_the_certificate(self):
        rec = t.receipt(fixture(), fixture()["repos"][0], SHA, cert(), "https://github.com/x/actions/runs/1")
        self.assertTrue(rec["verified"])
        self.assertEqual(rec["schema"], t.RECEIPT_SCHEMA)
        self.assertEqual(rec["github"]["sha"], rec["twigpine"]["newSha"])
        self.assertTrue(rec["twigpine"]["certUrl"].endswith("/certs/" + "c" * 64))
        self.assertIn("/repos/" + REPO_DID[len("did:key:"):] + "/hivepunk-1", rec["twigpine"]["explorerUrl"])

    def test_receipt_for_another_sha_is_not_verified(self):
        self.assertFalse(t.receipt(fixture(), fixture()["repos"][0], OLD, cert(), None)["verified"])

    def test_receipt_carries_checked_beside_verified(self):
        # Row 159 renames the label to "checked"; "verified" stays with the same value for the readers that take it.
        for sha in (SHA, OLD):
            rec = t.receipt(fixture(), fixture()["repos"][0], sha, cert(), None)
            self.assertIn("checked", rec)
            self.assertEqual(rec["checked"], rec["verified"])


LAG = json.load(open(os.path.join(ROOT, "fixtures", "twigpine-mirror", "lag-547-2026-11-30.json")))


class Lag(unittest.TestCase):
    """Guard 331: a commit left unmirrored for more than 2 h fails host-checks, on canned GitHub answers."""

    def setUp(self):
        self.results = tempfile.mkdtemp(prefix="twigpine-lag-")
        self.addCleanup(shutil.rmtree, self.results)
        self.fx = dict(fixture(), repos=[dict(fixture()["repos"][0], github="hivepunk-547")])
        self.now = t.parse_time(LAG["now"])
        sleep = unittest.mock.patch.object(t.time, "sleep", lambda s: None)
        sleep.start()
        self.addCleanup(sleep.stop)

    def write_receipts(self, *recs):
        os.makedirs(os.path.join(self.results, "hivepunk-547"), exist_ok=True)
        with open(os.path.join(self.results, "hivepunk-547", "twigpine-mirror.jsonl"), "w") as f:
            for rec in recs:
                f.write(json.dumps(rec) + "\n")

    def api(self, head=None, compare=None, compare_status=200):
        head, compare, seen = head or LAG["head"], compare or LAG["compare"], []

        def get(url):
            seen.append(url)
            if "/commits/main" in url:
                return 200, json.dumps(head).encode()
            if "/compare/" in url:
                return compare_status, json.dumps(compare).encode()
            return 404, b"{}"
        get.seen = seen
        return get

    def lag(self, get, now=None):
        return t.lag(self.fx, self.results, get, now or self.now)

    def test_547_on_30_nov_is_stale_though_its_head_is_minutes_old(self):
        self.write_receipts(LAG["receipt"])
        get = self.api()
        report = self.lag(get)
        row = report["repos"][0]
        self.assertEqual(row["state"], "stale")
        self.assertEqual((row["basis"], row["since"], row["unmirrored"]), ("oldest-unmirrored", "2026-11-30T06:00:22Z", 52))
        self.assertIn(f"/compare/{LAG['receipt']['twigpine']['newSha']}...{LAG['head']['sha']}", get.seen[1])
        self.assertEqual(t.lag_exit(report), t.EXIT_FAIL)

    def test_a_commit_under_2_h_old_is_within_the_grace(self):
        self.write_receipts(LAG["receipt"])
        report = self.lag(self.api(), now=t.parse_time("2026-11-30T07:59:00Z"))
        self.assertEqual(report["repos"][0]["state"], "within-grace")
        self.assertEqual(t.lag_exit(report), t.EXIT_OK)

    def test_in_sync_reads_no_compare(self):
        self.write_receipts(dict(LAG["receipt"], twigpine=dict(LAG["receipt"]["twigpine"], newSha=LAG["head"]["sha"])))
        get = self.api()
        report = self.lag(get)
        self.assertEqual(report["repos"][0]["state"], "in-sync")
        self.assertEqual(len(get.seen), 1)
        self.assertEqual(t.lag_exit(report), t.EXIT_OK)

    def test_a_receipt_not_on_github_is_judged_by_the_head_age(self):
        self.write_receipts(LAG["receipt"])
        head = dict(LAG["head"], commit={"committer": {"date": "2026-11-30T10:00:00Z"}})
        row = self.lag(self.api(head=head, compare={"message": "Not Found"}, compare_status=404))["repos"][0]
        self.assertEqual((row["state"], row["basis"]), ("stale", "head"))

    def test_the_newest_checked_receipt_counts_not_an_unchecked_one(self):
        unchecked = dict(LAG["receipt"], verified=False, twigpine=dict(LAG["receipt"]["twigpine"], newSha=LAG["head"]["sha"]))
        self.write_receipts(LAG["receipt"], unchecked)
        self.assertEqual(self.lag(self.api())["repos"][0]["state"], "stale")
        checked_only = dict(unchecked, verified=False, checked=True)
        self.write_receipts(LAG["receipt"], checked_only)
        self.assertEqual(self.lag(self.api())["repos"][0]["state"], "in-sync")

    def test_no_receipt_fails_and_an_unread_head_stops(self):
        report = self.lag(self.api())
        self.assertEqual(report["repos"][0]["state"], "no-receipt")
        self.assertEqual(t.lag_exit(report), t.EXIT_FAIL)
        self.write_receipts(LAG["receipt"])
        report = self.lag(lambda url: (502, b""))
        self.assertEqual(report["repos"][0]["state"], t.NOT_READ)
        self.assertEqual(t.lag_exit(report), t.EXIT_STOP)

    def test_a_repository_with_no_key_is_not_mirrored_and_not_judged(self):
        self.fx["repos"][0]["did"] = None
        report = self.lag(self.api())
        self.assertEqual(report["repos"], [])
        self.assertEqual(t.lag_exit(report), t.EXIT_STOP)

    def test_the_live_receipts_have_the_shape_lag_reads(self):
        for r in json.load(open(FIXTURE))["repos"]:
            rec = t.latest_receipt(os.path.join(ROOT, "results"), r["github"])
            self.assertIsNotNone(rec, r["github"])
            self.assertRegex(rec["twigpine"]["newSha"], "^[0-9a-f]{40}$")


class BusyNode(unittest.TestCase):
    """4 Dec 2026: the node answered 503 overloaded to one leg most hours; a busy answer is retried, nothing else is."""
    BUSY = 'Error: POST /git-receive-pack returned 503 Service Unavailable: {"error":"overloaded","message":"git service at capacity for this caller, retry shortly"}'

    def go(self, answers):
        calls, waits = [], []

        def run(cmd, env):
            calls.append(cmd)
            return answers[len(calls) - 1]
        got = t.push_when_free(["git", "push"], {}, run=run, sleep=waits.append)
        return got, len(calls), waits

    def test_busy_twice_then_pushed(self):
        self.assertEqual(self.go([(128, self.BUSY), (128, self.BUSY), (0, "")]), ((0, ""), 3, [20, 60]))

    def test_four_busy_answers_return_the_refusal(self):
        got, n, waits = self.go([(128, self.BUSY)] * 4)
        self.assertEqual((got[0], n, waits), (128, 4, [20, 60, 120]))

    def test_any_other_refusal_is_not_retried(self):
        self.assertEqual(self.go([(1, "! [rejected] main -> main (non-fast-forward)")]), ((1, "! [rejected] main -> main (non-fast-forward)"), 1, []))
        self.assertEqual(self.go([(128, "returned 503 Service Unavailable: maintenance")])[1], 1)


class AfterThePush(unittest.TestCase):
    def report(self, **rows):
        node = {"read": True, "didMatchesPin": True}
        return {"gate": {"nodeState": node}, "repos": [{"repo": k, **v} for k, v in rows.items()]}

    def test_a_repo_that_moved_again_after_its_own_push_passes(self):
        rep = self.report(a={"state": "behind", "twigpineSha": SHA}, b={"state": "in-sync"})
        self.assertEqual(t.check_exit(rep, True, {"a": SHA}), t.EXIT_OK)

    def test_behind_what_it_pushed_or_with_no_push_fails(self):
        rep = self.report(a={"state": "behind", "twigpineSha": OLD})
        self.assertEqual(t.check_exit(rep, True, {"a": SHA}), t.EXIT_FAIL)
        self.assertEqual(t.check_exit(rep, True, {}), t.EXIT_FAIL)
        self.assertEqual(t.check_exit(rep, True), t.EXIT_FAIL)

    def test_only_verified_receipts_count(self):
        d = tempfile.mkdtemp()
        try:
            for repo, ok in (("a", True), ("b", False)):
                os.makedirs(os.path.join(d, repo))
                with open(os.path.join(d, repo, "twigpine-mirror.json"), "w") as f:
                    json.dump({"repo": repo, "verified": ok, "twigpine": {"newSha": SHA}}, f)
            self.assertEqual(t.pushed_this_run(d), {"a": SHA})
        finally:
            shutil.rmtree(d)

class Workflow(unittest.TestCase):
    def test_each_leg_gets_only_its_own_secret_and_the_mirror_is_switched(self):
        text = open(WORKFLOW).read()
        self.assertIn("secrets[matrix.seedName]", text)
        self.assertNotIn("toJSON(secrets)", text)
        self.assertIn("vars.TWIGPINE_MIRROR == 'on'", text)
        self.assertIn("environment: twigpine-mirror", text)
        self.assertNotIn("--force", text)

    def test_behind_never_holds_the_pushes_back_and_is_red_after_them(self):
        text = open(WORKFLOW).read()
        check_job = text[text.index("  check:"):text.index("  mirror:")]
        verify_job = text[text.index("  verify:"):]
        self.assertNotIn("--expect-live", check_job)
        self.assertIn("check --expect-live --pushed receipts", verify_job)
        self.assertIn("needs: [mirror, record]", verify_job)

    def test_a_receipt_is_kept_when_the_same_certificate_moves_to_a_new_sha(self):
        # node.twigpine.com keeps one certificate per branch and rewrites it (same id) on each push (28 Nov, 1071).
        text = open(WORKFLOW).read()
        self.assertIn('(last["twigpine"]["certId"], last["twigpine"]["newSha"])', text)


if __name__ == "__main__":
    unittest.main()
