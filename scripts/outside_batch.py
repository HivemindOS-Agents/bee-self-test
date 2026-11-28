#!/usr/bin/env python3
"""The HiveOS Evidence Lab's weekly outside batch: +10 entries every 7 days, never past the criteria (dev update
2026-11-27 row 134, guard 298). Day 1 was Thursday 27 Nov 2026 (batch 0, the nine seed entries); each Wednesday (Days 7,
14, 21, 28 ...) adds batch n+1.

Read-only, keyless sources (each one that does not answer is recorded "not read"; the batch stops only when none do):
  - MCP Registry   https://registry.modelcontextprotocol.io/v0/servers?search=x402  (repository.url)
  - Agentic.Market https://api.agentic.market/v1/services                             (any github.com link in a record)
  - Autonomo       https://autonomo.fun/api/v1/projects                               (any github.com link in a record)
  - Bazaar         https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources (any github.com link in a record)
  - x402scan is never read: its reads are paid, and nothing here pays.
Each candidate repository is then read on GitHub's public API (repository, default branch head, git tree, package.json
at that commit) and must pass every selection criterion of §70.6:
  1. Base: the catalog record names Base (its CAIP-2 id from scripts/chains.py, or "base"), or the repository's
     description or topics do.
  2. Found in a public catalog (every candidate comes from one).
  3. A licence (GitHub's license field).
  4. A real self-test: test files in the tree and a test command scripts/outside_detect.py can pick.
  5. A commit in the last 60 days on the default branch.
  6. No .exe, .dll, .so or .dylib anywhere in the tree (rule 24).
  7. Not run, funded or paid by HiveOS: the owner is not HivemindOS-Agents or LiamVisionary, and no address in the
     catalog record is a Hive wallet (outside/hive-wallets.json).
  8. Not token-promo only: a name and description led by pump / airdrop / memecoin / presale words is refused.
Never re-added: a repository already in seed.json, or one withdrawn at its operator's request (outside/withdrawn.json,
by hash: it comes back only through a new claim). At most 10 a batch; fewer pass, fewer are added. Each new entry is
pinned to its default branch's head commit, with "added" (the day) and "batch". One line per run goes to
outside/batches.jsonl: {at, batch, added, considered, refused: {criterion: count}, sources: {name: read|not read}}.

  outside_batch.py run [--out-new FILE]   writes seed.json and batches.jsonl in the current directory; FILE gets the new
                                          repositories, one a line, for the workflow to dispatch (GITHUB_TOKEN is used
                                          for GitHub's read limits when set)
  outside_batch.py --self-test            fixtures/outside-batch/responses.json stands in for every read

Runs no outside code."""
import datetime, json, os, pathlib, re, sys, urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chains  # noqa: E402
import outside_detect  # noqa: E402
import outside_record  # noqa: E402

MOST = 10
CANDIDATES_MOST = 120
FRESH_DAYS = 60
GH = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
SOURCES = {
    "mcp-registry": "https://registry.modelcontextprotocol.io/v0/servers?search=x402&limit=100",
    "agentic-market": "https://api.agentic.market/v1/services?limit=200",
    "autonomo": "https://autonomo.fun/api/v1/projects?limit=200",
    "bazaar": "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources?limit=200",
}
NOT_READ = {"x402scan": "not read: its reads are paid"}
GITHUB_LINK = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?=[/#?\s\"'<>)\]]|$)")
BASE = re.compile(re.escape(chains.caip2(chains.BASE)) + r"\b|\bbase\b", re.I)
PROMO = re.compile(r"\b(pump|airdrops?|memecoins?|presale|moon(?:shot)?|1000x|degen)\b", re.I)
BINARY = re.compile(r"\.(exe|dll|so|dylib)$", re.I)
TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec)/|(\.|_)(test|spec)\.[cm]?[jt]sx?$|(^|/)test_[^/]+\.py$|_test\.(py|go)$")
WALLET = re.compile(r"0x[0-9a-fA-F]{40}")
CRITERIA = ("base", "licence", "self-test", "recent commit", "native binaries", "hive-run", "token promo", "not readable")


class Reader:
    """GET with a timeout; returns (status, body text). A fixture map replaces the network in --self-test."""

    def __init__(self, fixtures=None, token=None):
        self.fixtures, self.token = fixtures, token

    def get(self, url):
        if self.fixtures is not None:
            hit = self.fixtures.get(url)
            return (404, "") if hit is None else (hit.get("status", 200), hit["body"] if isinstance(hit["body"], str) else json.dumps(hit["body"]))
        headers = {"user-agent": "bee-self-test-outside-batch", "accept": "application/json"}
        if self.token and url.startswith(GH):
            headers["authorization"] = f"Bearer {self.token}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as answer:
                return answer.status, answer.read(5_000_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            return error.code, ""
        except Exception:
            return 0, ""

    def json(self, url):
        status, body = self.get(url)
        if status != 200:
            return None
        try:
            return json.loads(body)
        except ValueError:
            return None


def candidates(reader):
    """{repo: {"sources": [...], "text": catalog words, "wallets": {...}}} and {source: read|not read}."""
    found, seen = {}, dict(NOT_READ)
    for name, url in SOURCES.items():
        data = reader.json(url)
        if data is None:
            seen[name] = "not read"
            continue
        seen[name] = "read"
        if name == "mcp-registry":
            records, page = [], data
            for _ in range(10):  # its pages, by cursor, up to 1,000 servers
                records += [(x.get("server") or {}) for x in (page or {}).get("servers", []) if isinstance(x, dict)]
                cursor = ((page or {}).get("metadata") or {}).get("nextCursor")
                if not cursor:
                    break
                page = reader.json(f"{url}&cursor={urllib.parse.quote(str(cursor), safe='')}")
        elif isinstance(data, dict):
            records = next((v for k, v in data.items() if k in ("services", "data", "items", "projects") and isinstance(v, list)), [])
        else:
            records = data if isinstance(data, list) else []
        for rec in records:
            text = json.dumps(rec)
            for owner, repo in GITHUB_LINK.findall(text):
                if repo.lower() in ("orgs", "sponsors", "features", "about"):
                    continue
                key = f"{owner}/{repo}"
                hit = found.setdefault(key, {"sources": [], "text": "", "wallets": set(), "title": ""})
                if name not in hit["sources"]:
                    hit["sources"].append(name)
                words = " ".join(str(rec.get(k) or "") for k in ("name", "title", "description", "networks"))
                hit["text"] += " " + words
                hit["title"] = hit["title"] or str(rec.get("title") or rec.get("name") or "")[:80]
                hit["wallets"].update(w.lower() for w in WALLET.findall(text))
    return found, seen


def screen(reader, repo, hit, hive_wallets, now):
    """None when it passes, else the first criterion it fails. On a pass, also returns the new entry."""
    meta = reader.json(f"{GH}/repos/{repo}")
    if not meta or meta.get("private") or meta.get("archived"):
        return "not readable", None
    repo = meta.get("full_name") or repo
    if outside_record.is_hive(repo):
        return "hive-run", None
    if hit["wallets"] & hive_wallets:
        return "hive-run", None
    words = f"{hit['text']} {meta.get('description') or ''} {' '.join(meta.get('topics') or [])}"
    if not BASE.search(words):
        return "base", None
    if not (meta.get("license") or {}).get("spdx_id") or (meta.get("license") or {}).get("spdx_id") == "NOASSERTION":
        return "licence", None
    branch = meta.get("default_branch") or "main"
    head = reader.json(f"{GH}/repos/{repo}/commits/{branch}")
    sha = (head or {}).get("sha")
    when = (((head or {}).get("commit") or {}).get("committer") or {}).get("date")
    if not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha) and isinstance(when, str)):
        return "not readable", None
    if (now - outside_record.parse(when)).days > FRESH_DAYS:
        return "recent commit", None
    tree = reader.json(f"{GH}/repos/{repo}/git/trees/{sha}?recursive=1")
    if not tree or tree.get("truncated") and not tree.get("tree"):
        return "not readable", None
    files = {t["path"] for t in tree.get("tree", []) if t.get("type") == "blob" and isinstance(t.get("path"), str)}
    if any(BINARY.search(f) for f in files):
        return "native binaries", None
    tests = [f for f in files if TEST_FILE.search(f) and "node_modules/" not in f]
    promo = len(PROMO.findall(f"{hit['title']} {meta.get('description') or ''}"))
    if promo >= 2 or (promo and not tests):
        return "token promo", None
    if not tests:
        return "self-test", None
    got = outside_detect.detect(files, lambda path: (lambda r: r[1] if r[0] == 200 else None)(reader.get(f"{RAW}/{repo}/{sha}/{path}")) if path in files else None)
    if "install" not in got:
        return "self-test", None
    return None, {"repo": repo, "name": (hit["title"] or repo.split("/")[1])[:80], "commit": sha, "dir": got["dir"], "install": got["install"],
                  "test": got["test"], "source": f"{' + '.join(hit['sources'])} screen, {now.strftime('%Y-%m-%d')}", "_tests": len(tests), "_sources": len(hit["sources"])}


def ran_this_week(root, now):
    """A batch that read at least one source in the last 6 days: the schedule and the agents service's Wednesday dispatch
    both start one, and only the first counts (pace never doubles)."""
    try:
        lines = (pathlib.Path(root) / "outside" / "batches.jsonl").read_text().splitlines()
    except OSError:
        return False
    for l in lines:
        try:
            r = json.loads(l)
            at = outside_record.parse(r["at"])
        except (ValueError, KeyError, TypeError):
            continue
        if (now - at).total_seconds() < 6 * 86400 and any(v == "read" for v in (r.get("sources") or {}).values()):
            return True
    return False


def run(reader, root=".", now=None, force=False):
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not force and ran_this_week(root, now):
        return {"at": outside_record.stamp_of(now), "skipped": "a batch already ran in the last 6 days", "sources": {}}, []
    seed_path = root / "outside" / "seed.json"
    seed = json.loads(seed_path.read_text())
    listed = {e["repo"].lower() for e in seed["entries"]}
    withdrawn = outside_record.load_withdrawn(root)
    try:
        hive_wallets = {w.lower() for w in json.loads((root / "outside" / "hive-wallets.json").read_text()).get("wallets", [])}
    except (OSError, ValueError):
        hive_wallets = set()
    batch = max([int(e.get("batch") or 0) for e in seed["entries"]] + [0]) + 1
    found, seen = candidates(reader)
    line = {"at": outside_record.stamp_of(now), "batch": batch, "added": 0, "considered": 0, "refused": {c: 0 for c in CRITERIA}, "sources": seen}
    if not any(v == "read" for v in seen.values()):
        line["refused"] = {}
        _append(root, line)
        return line, []
    passed = []
    for repo, hit in sorted(found.items(), key=lambda kv: (-len(kv[1]["sources"]), kv[0].lower())):
        if repo.lower() in listed or outside_record.withdrawn_hash(repo) in withdrawn:
            continue
        if line["considered"] >= CANDIDATES_MOST:
            break
        line["considered"] += 1
        why, entry = screen(reader, repo, hit, hive_wallets, now)
        if why:
            line["refused"][why] += 1
        elif entry["repo"].lower() not in listed and outside_record.withdrawn_hash(entry["repo"]) not in withdrawn:
            passed.append(entry)
            listed.add(entry["repo"].lower())
    passed.sort(key=lambda e: (-e["_sources"], -e["_tests"], e["repo"].lower()))
    new = []
    for e in passed[:MOST]:
        e = {k: v for k, v in e.items() if not k.startswith("_")}
        e.update(added=now.strftime("%Y-%m-%d"), batch=batch)
        new.append(e)
    seed["entries"].extend(new)
    if new:
        seed_path.write_text(json.dumps(seed, indent=2) + "\n")
    line["added"] = len(new)
    line["passed_not_added"] = max(0, len(passed) - MOST)
    _append(root, line)
    return line, [e["repo"] for e in new]


def _append(root, line):
    with open(pathlib.Path(root) / "outside" / "batches.jsonl", "a") as out:
        out.write(json.dumps(line, sort_keys=True) + "\n")


def self_test():
    import shutil, tempfile
    base = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "outside-batch"
    fixtures = json.loads((base / "responses.json").read_text())
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    now = datetime.datetime(2026, 12, 4, 9, 0, tzinfo=datetime.timezone.utc)
    d = pathlib.Path(tempfile.mkdtemp(prefix="outside-batch-"))
    (d / "outside").mkdir()
    shutil.copy(base / "seed.json", d / "outside" / "seed.json")
    shutil.copy(base / "withdrawn.json", d / "outside" / "withdrawn.json")
    (d / "outside" / "hive-wallets.json").write_text(json.dumps({"wallets": ["0x0Adb5f9299344bF4E1862713cABACe0258e32673"]}))
    line, new = run(Reader(fixtures), d, now)
    ok(new == ["good-org/pay-mcp", "solo/x402-tools"], f"the two passing repositories, in order: {new}")
    ok(line["batch"] == 1 and line["added"] == 2, f"batch 1 adds 2: {line}")
    r = line["refused"]
    want = {"base": 1, "licence": 1, "self-test": 1, "recent commit": 1, "native binaries": 1, "hive-run": 2, "token promo": 1, "not readable": 1}
    ok({k: v for k, v in r.items() if v} == want, f"each criterion refuses its case: {r}")
    ok(line["sources"]["x402scan"].startswith("not read") and line["sources"]["autonomo"] == "not read" and line["sources"]["mcp-registry"] == "read", f"sources: {line['sources']}")
    seed = json.loads((d / "outside" / "seed.json").read_text())
    e = next(x for x in seed["entries"] if x["repo"] == "good-org/pay-mcp")
    ok(e["commit"] == "1" * 40 and e["install"] == "npm ci" and e["test"] == "npm test" and e["added"] == "2026-12-04" and e["batch"] == 1, f"the entry: {e}")
    ok(not any(x["repo"] == "gone/withdrawn-tool" for x in seed["entries"]), "a withdrawn repository is never re-added")
    ok(sum(1 for x in seed["entries"] if x["repo"].lower() == "listed/already") == 1, "a listed repository is not added twice")
    # The cap: with eleven passing, ten are added.
    many = dict(fixtures)
    links = []
    for i in range(11):
        repo = f"many/r{i:02d}"
        links.append({"repository": {"url": f"https://github.com/{repo}"}, "description": "x402 on Base"})
        for k, v in fixtures.items():
            if "good-org/pay-mcp" in k:
                many[k.replace("good-org/pay-mcp", repo)] = json.loads(json.dumps(v).replace("good-org/pay-mcp", repo))
    many[SOURCES["mcp-registry"]] = {"body": {"servers": [{"server": x} for x in links]}}
    many[SOURCES["agentic-market"]] = {"body": {"services": []}}
    d2 = pathlib.Path(tempfile.mkdtemp(prefix="outside-batch-"))
    (d2 / "outside").mkdir()
    (d2 / "outside" / "seed.json").write_text(json.dumps({"v": 1, "entries": [{"repo": "a/b", "commit": "0" * 40, "batch": 0}]}))
    line2, new2 = run(Reader(many), d2, now)
    ok(len(new2) == MOST and line2["passed_not_added"] == 1, f"ten a batch at most: {len(new2)}, {line2.get('passed_not_added')}")
    # No source answers: nothing is added and the line says so.
    d3 = pathlib.Path(tempfile.mkdtemp(prefix="outside-batch-"))
    (d3 / "outside").mkdir()
    shutil.copy(base / "seed.json", d3 / "outside" / "seed.json")
    line3, new3 = run(Reader({}), d3, now)
    ok(new3 == [] and all(v != "read" for v in line3["sources"].values()), "no source read: nothing added")
    # Twice in one week (the schedule and the agents service's dispatch): the second adds nothing.
    line4, new4 = run(Reader(fixtures), d, now + datetime.timedelta(hours=3))
    ok(new4 == [] and line4.get("skipped"), f"a second batch in the same week adds nothing: {line4}")
    line5, _ = run(Reader(fixtures), d, now + datetime.timedelta(days=7))
    ok(not line5.get("skipped") and line5["batch"] == 2, f"the next week's batch runs: {line5.get('batch')}")
    for path in (d, d2, d3):
        shutil.rmtree(path, ignore_errors=True)
    for b in bad:
        print("FAIL", b)
    print(f"outside_batch self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    line, new = run(Reader(token=os.environ.get("GITHUB_TOKEN")), force="--force" in argv)
    print(json.dumps(line, sort_keys=True))
    if "--out-new" in argv:
        pathlib.Path(argv[argv.index("--out-new") + 1]).write_text("".join(f"{r}\n" for r in new))
    if line.get("skipped"):
        return 0
    return 0 if any(v == "read" for v in line["sources"].values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
