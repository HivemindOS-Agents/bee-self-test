#!/usr/bin/env python3
"""Cross-operator re-runs: an outside operator re-runs a HivemindOS agent's tool on their own runner (dev update
2026-11-27 row 134, Phase 3, by Day 15). The operator copies outside/cross-rerun-template.yml into a public repository
they own, runs it, and opens a bee-scouts issue titled "HiveOS Evidence Lab re-run: hivepunk-<n>/<bundle id>" with the
run's address in the body. Daily, cross-rerun-intake.yml checks each one through GitHub's public API only:

  - the run is in a public repository whose owner is not HivemindOS's (HivemindOS-Agents, LiamVisionary), and it has
    completed;
  - the workflow file at the run's commit checks out HivemindOS-Agents/bee-self-test at a full 40-hex commit that is in
    bee-self-test's history, runs scripts/verify_claims.py, and names the bundle;
  - its artifact hiveos-rerun holds hiveos-rerun.json naming the same repository and bundle, with REPRODUCED,
    DIFFERENT or UNABLE.

Then cross-reruns/<repo>/<bundle>--<operator>.json is written: {"v":1, "kind":"cross-rerun", repo, bundle, result,
observed, operator, "operator_differs": true, their_run, pinned, at, intake_run}. A DIFFERENT or UNABLE is recorded the
same way as a REPRODUCED. One record per operator and bundle; a later run does not overwrite it. This folder is apart
from rescores/, whose readers expect a numeric Hive peer.

  cross_rerun_intake.py run          in the current directory (GITHUB_TOKEN is needed to download artifacts)
  cross_rerun_intake.py --self-test  fixtures/cross-rerun/responses.json stands in for every read

Runs no outside code: it reads JSON and one workflow file."""
import base64, datetime, io, json, os, pathlib, re, sys, urllib.error, urllib.parse, urllib.request, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import outside_record  # noqa: E402
import runtime_verdict  # noqa: E402
from outside_batch import GH, RAW, Reader  # noqa: E402

ORG = os.environ.get("GITHUB_REPOSITORY_OWNER", "HivemindOS-Agents")
TITLE = re.compile(r"^HiveOS Evidence Lab re-run: (hivepunk-[1-9][0-9]{0,5})/(prf-[1-9][0-9]{0,5}-[a-z0-9-]{2,48}-[0-9a-f]{7})$")
RUN_URL = re.compile(r"https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})/actions/runs/([0-9]{1,20})")
PIN = re.compile(r"repository:\s*HivemindOS-Agents/bee-self-test\s*\n\s*ref:\s*([0-9a-f]{40})\b", re.I)


class ByteReader(Reader):
    """Adds artifact downloads: the API answers a redirect to storage, which is fetched without the token."""

    def zip(self, url):
        if self.fixtures is not None:
            hit = self.fixtures.get(url)
            return base64.b64decode(hit["b64"]) if hit else None

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        headers = {"user-agent": "bee-self-test-cross-rerun", "accept": "application/vnd.github+json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        try:
            urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url, headers=headers), timeout=20)
            return None
        except urllib.error.HTTPError as answer:
            where = answer.headers.get("location") if answer.code in (301, 302, 303, 307) else None
        except Exception:
            return None
        if not where or not where.startswith("https://"):
            return None
        try:
            with urllib.request.urlopen(urllib.request.Request(where, headers={"user-agent": "bee-self-test-cross-rerun"}), timeout=30) as got:
                return got.read(2_000_000)
        except Exception:
            return None


def search_url(org):
    q = f'repo:{org}/bee-scouts in:title "HiveOS Evidence Lab re-run"'
    return f"{GH}/search/issues?q={urllib.parse.quote(q)}&per_page=100"


def check(reader, repo, bundle, body, org=ORG):
    """(record, None) when the submission holds, else (None, why)."""
    m = RUN_URL.search(body or "")
    if not m:
        return None, "no run address in the issue"
    owner, name, run_id = m.groups()
    if owner.lower() in outside_record.HIVE_OWNERS:
        return None, "HivemindOS's own run is not a cross-operator re-run"
    run = reader.json(f"{GH}/repos/{owner}/{name}/actions/runs/{run_id}")
    if not run:
        return None, "the run could not be read"
    if (run.get("repository") or {}).get("private") is not False or run.get("status") != "completed":
        return None, "the run is not public and finished"
    path, sha = run.get("path"), run.get("head_sha")
    if not (isinstance(path, str) and path.startswith(".github/workflows/") and isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha)):
        return None, "the run names no workflow file"
    status, text = reader.get(f"{RAW}/{owner}/{name}/{sha}/{path.split('@')[0]}")
    pin = PIN.search(text) if status == 200 else None
    if not pin or "scripts/verify_claims.py" not in text or f"{repo}/{bundle}" not in text:
        return None, "the workflow does not pin bee-self-test, run verify_claims.py and name the bundle"
    if not reader.json(f"{GH}/repos/{org}/bee-self-test/commits/{pin.group(1)}"):
        return None, "the pinned bee-self-test commit is not in its history"
    arts = reader.json(f"{GH}/repos/{owner}/{name}/actions/runs/{run_id}/artifacts") or {}
    art = next((a for a in arts.get("artifacts", []) if a.get("name") == "hiveos-rerun" and not a.get("expired")), None)
    blob = reader.zip(art["archive_download_url"]) if art and isinstance(art.get("archive_download_url"), str) else None
    try:
        got = json.loads(zipfile.ZipFile(io.BytesIO(blob)).read("hiveos-rerun.json")) if blob else None
    except (zipfile.BadZipFile, KeyError, ValueError):
        got = None
    if not isinstance(got, dict) or got.get("repo") != repo or got.get("bundle") != bundle or got.get("result") not in ("REPRODUCED", "DIFFERENT", "UNABLE"):
        return None, "the artifact does not hold this bundle's result"
    observed = re.sub(r"[^A-Za-z0-9 ,./:()'-]", "", str(got.get("observed") or ""))[:200]
    rec = {"v": 1, "kind": "cross-rerun", "repo": repo, "bundle": bundle, "result": got["result"], "observed": observed,
           "operator": owner, "operator_differs": True, "their_run": m.group(0), "pinned": pin.group(1)}
    # Row 179 (guard 396): what the claim needs (the artifact's, which verify_claims.py worked out from the bundle, with
    # the floor for the bundle's self-test added) and what the operator's runner ran it on. An artifact from a template
    # older than these fields says nothing: its runtime is unknown and the record reads inconclusive, never checked.
    clean = lambda v: v if isinstance(v, str) and all(runtime_verdict.TOKEN.match(t) for t in (runtime_verdict.tokens(v) or ["?"])) else None
    bundle_json = reader.json(f"{RAW}/{org}/{repo}/main/proofs/{bundle}.json") or {}
    path = str(((bundle_json.get("scorer") or {}) if isinstance(bundle_json, dict) else {}).get("path") or "")
    # With neither the artifact's requirement nor the bundle's file to work one out, the requirement is unknown: never
    # "none", which would let any run match.
    floor = runtime_verdict.floor(path) if path else (None if clean(got.get("runtime_required")) else runtime_verdict.UNKNOWN)
    required = runtime_verdict.union(clean(got.get("runtime_required")), floor)
    if isinstance(bundle_json, dict) and bundle_json.get("runtime_required"):
        required = runtime_verdict.union(bundle_json["runtime_required"], required)
    return runtime_verdict.stamp(rec, required, clean(got.get("runtime_ran")) or runtime_verdict.UNKNOWN), None


def run(reader, root=".", now=None, org=ORG, intake_run=""):
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    found = reader.json(search_url(org))
    if found is None:
        print("the re-run issues could not be read", file=sys.stderr)
        return None
    written, refused = [], []
    for item in sorted(found.get("items", []), key=lambda i: str(i.get("created_at") or "")):
        t = TITLE.match(str(item.get("title") or "").strip())
        if not t:
            continue
        repo, bundle = t.groups()
        rec, why = check(reader, repo, bundle, str(item.get("body") or ""), org)
        if not rec:
            refused.append((item.get("html_url"), why))
            continue
        path = root / "cross-reruns" / repo / f"{bundle}--{rec['operator'].lower()}.json"
        if path.exists():
            continue
        rec.update(at=outside_record.stamp_of(now), intake_run=intake_run, issue=item.get("html_url"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=2) + "\n")
        written.append(str(path.relative_to(root)))
    for url, why in refused:
        print(f"not recorded: {url}: {why}")
    return written


def self_test():
    import shutil, tempfile
    base = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "cross-rerun"
    fixtures = json.loads((base / "responses.json").read_text())
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    d = pathlib.Path(tempfile.mkdtemp(prefix="cross-rerun-"))
    now = datetime.datetime(2026, 12, 10, 8, 0, tzinfo=datetime.timezone.utc)
    got = run(ByteReader(fixtures), d, now, org="HivemindOS-Agents", intake_run="https://x/run")
    ok(got == ["cross-reruns/hivepunk-547/prf-547-demo-tool-0000001--outside-op.json", "cross-reruns/hivepunk-547/prf-547-demo-tool-0000002--outside-op.json"],
       f"the good REPRODUCED and the good DIFFERENT are recorded, the rest refused: {got}")
    rec = json.loads((d / got[0]).read_text()) if got else {}
    ok(rec.get("operator_differs") is True and rec.get("result") == "REPRODUCED" and rec.get("pinned") == "b" * 40, f"the record: {rec}")
    # Row 179: an artifact with no runtime fields (a template older than them) is kept, and reads inconclusive.
    ok(rec.get("runtime_ran") == "unknown" and rec.get("runtime_verdict") == "inconclusive", f"an old artifact's runtime: {rec}")
    if len(got) > 1:
        ok(json.loads((d / got[1]).read_text()).get("result") == "DIFFERENT", "a DIFFERENT is recorded like a pass")
    again = run(ByteReader(fixtures), d, now, org="HivemindOS-Agents")
    ok(again == [], "one record per operator and bundle")
    ok(run(ByteReader({}), d, now) is None, "issues not read: nothing written")
    shutil.rmtree(d, ignore_errors=True)
    for b in bad:
        print("FAIL", b)
    print(f"cross_rerun_intake self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    run_url = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
    got = run(ByteReader(token=os.environ.get("GITHUB_TOKEN")), intake_run=run_url)
    if got is None:
        return 1
    print(f"{len(got)} cross-operator re-run(s) recorded")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
