#!/usr/bin/env python3
"""Guard 412 (1 Dec 2026 dev update, section 106, row 186; question 166): a pinned fixture names where it came from.

A pinned fixture is a saved copy of someone else's public data that a tool's self-test reads instead of the network: a
pinned BankrBot/skills tree, a saved Bazaar listing, a release list. Each one is recorded in its folder's PINS.json,
beside the file, with the URL it was read from, when (UTC) and the sha256 of the bytes committed:

    tools/<tool>/fixtures/PINS.json
    {"v": 1,
     "fixtures": [{"file": "bazaar-2026-12-01.json", "source_url": "https://...", "retrieved_at": "2026-12-01T12:49:00Z",
                   "sha256": "<64 hex of the file's bytes>"}],
     "handwritten": ["expected_problems.txt"]}

`handwritten` names the test cases written by hand (no source). A Hey Research Lab snapshot (heyresearch.xyz, CC BY 4.0)
also carries `citation`, naming HEY Research Lab and its URL, and is never a folder's only pinned source.

Fails (exit 1):
  - a PINS.json entry without source_url (https), retrieved_at (ISO UTC ending in Z) or sha256 (64 hex), or whose
    sha256 is not the committed file's, or that names a file not committed;
  - in a target-class folder (it has agent-app.json, or its README opens with the "Unofficial. Made by an AI agent"
    disclosure of row 183), a file under fixtures/ that PINS.json does not list as pinned or handwritten;
  - a pinned file changed in place by a commit on or after ENFORCE_FROM: a re-fetch that disagrees lands as a new dated
    file and a new PINS.json entry, and the old one stays (the drift is the record);
  - a Hey snapshot without its citation, or a folder whose only pinned sources are Hey's.
Fixtures of other tools, written before this guard and listed nowhere, are counted, never failed: they are test cases.

    python3 scripts/fixture_pins.py --self-test          # the fixtures only, no network
    python3 scripts/fixture_pins.py DIR...               # each DIR a clone of an agent repository (blobless is fine)
    python3 scripts/fixture_pins.py --refetch DIR...     # also re-read each source_url, keyless, and flag a drift

--refetch never fails a run on a drift: a re-read whose bytes differ is a `drift` flag and the committed fixture stays
until a person or a new dated fixture replaces it; an outage, a refusal or a page over the size cap is `unknown`, never a
zero and never a pass. It reads only https URLs, with no credentials, and writes nothing.

Exit 0: no problem. 1: a problem above. 2: a repository could not be read. It is a CI rule: it blocks the host's merge
and tells the team; it never stops an agent.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

ENFORCE_FROM = "2026-12-01"
PINS = "PINS.json"
FIXTURE_DIR = re.compile(r"^(tools/[^/]+(?:/[^/]+)*?)/fixtures/")
UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?Z$")
SHA = re.compile(r"^[0-9a-f]{64}$")
DISCLOSURE = "Unofficial. Made by an AI agent"
HEY = re.compile(r"^https://(?:[a-z0-9-]+\.)*heyresearch\.xyz(?:[/?#]|$)", re.I)
MAX_BYTES = 20 * 1024 * 1024


def git(repo, *args, data=False):
    out = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True, timeout=120)
    return out.stdout if data else out.stdout.decode("utf-8", "replace")


def check_pins(folder, pins, committed, blob):
    """Problems with one folder's PINS.json. `committed`: the paths under the folder's fixtures/ at HEAD; `blob(path)`
    the committed bytes. Pure apart from blob()."""
    out = []
    if not isinstance(pins, dict) or not isinstance(pins.get("fixtures", []), list) or not isinstance(pins.get("handwritten", []), list):
        return [f"{folder}/fixtures/{PINS}: not a PINS file (v, fixtures[], handwritten[])"]
    pinned_sources = []
    for i, f in enumerate(pins.get("fixtures", [])):
        name = f.get("file") if isinstance(f, dict) else None
        where = f"{folder}/fixtures/{PINS} fixtures[{i}]" + (f" ({name})" if isinstance(name, str) else "")
        if not isinstance(name, str) or not name or name.startswith("/") or ".." in name.split("/"):
            out.append(f"{where}: no file")
            continue
        url, at, sha = f.get("source_url"), f.get("retrieved_at"), f.get("sha256")
        if not isinstance(url, str) or not url.startswith("https://"):
            out.append(f"{where}: no source_url (an https URL)")
        if not isinstance(at, str) or not UTC.match(at):
            out.append(f"{where}: no retrieved_at in UTC (YYYY-MM-DDTHH:MM:SSZ)")
        if not isinstance(sha, str) or not SHA.match(sha):
            out.append(f"{where}: no sha256 (64 hex)")
        path = f"{folder}/fixtures/{name}"
        if path not in committed:
            out.append(f"{where}: the file is not committed")
        elif isinstance(sha, str) and SHA.match(sha) and hashlib.sha256(blob(path)).hexdigest() != sha:
            out.append(f"{where}: sha256 is not the committed file's")
        if isinstance(url, str):
            pinned_sources.append(url)
            if HEY.match(url):
                cite = f.get("citation")
                if not isinstance(cite, str) or "HEY Research Lab" not in cite or "heyresearch.xyz" not in cite:
                    out.append(f"{where}: a Hey snapshot needs its citation (HEY Research Lab, its URL, the day retrieved)")
    if pinned_sources and all(HEY.match(u) for u in pinned_sources):
        out.append(f"{folder}/fixtures/{PINS}: Hey's snapshot is its only pinned source; it confirms, it is never the only evidence")
    return out


def target_class(repo, folder, files):
    """A row 183 target-class or app folder: agent-app.json, or the disclosure at the top of its README."""
    if f"{folder}/agent-app.json" in files:
        return True
    readme = next((p for p in (f"{folder}/README.md", f"{folder}/readme.md") if p in files), None)
    if not readme:
        return False
    head = "\n".join(git(repo, "show", f"HEAD:{readme}").splitlines()[:6])
    return DISCLOSURE in head


def overwritten(repo, path):
    """Commits on or after ENFORCE_FROM that changed this committed file in place (or added it again)."""
    log = git(repo, "log", "--format=%H %cI", "--diff-filter=AM", "--follow", "--", path).split("\n")
    rows = [line.split(" ", 1) for line in log if line.strip()]
    # The oldest A is the file's arrival; every later A or M rewrote those bytes under the same name.
    later = rows[:-1]
    return [sha[:7] for sha, when in later if when[:10] >= ENFORCE_FROM]


def check_repo(repo):
    files = set(git(repo, "ls-tree", "-r", "--name-only", "HEAD").split("\n")) - {""}
    folders = {}
    for p in files:
        m = FIXTURE_DIR.match(p)
        if m:
            folders.setdefault(m.group(1), set()).add(p)
    problems, counted = [], {"folders": 0, "pinned": 0, "handwritten": 0, "unlisted_legacy": 0}
    name = os.path.basename(os.path.abspath(repo))
    for folder, committed in sorted(folders.items()):
        counted["folders"] += 1
        pins_path = f"{folder}/fixtures/{PINS}"
        pins = None
        if pins_path in committed:
            try:
                pins = json.loads(git(repo, "show", f"HEAD:{pins_path}"))
            except ValueError:
                problems.append(f"{name}:{pins_path}: not JSON")
                continue
        target = target_class(repo, folder, files)
        listed = set()
        if pins is not None:
            problems += [f"{name}:{p}" for p in check_pins(folder, pins, committed, lambda p: git(repo, "show", f"HEAD:{p}", data=True))]
            pinned = [f.get("file") for f in pins.get("fixtures", []) if isinstance(f, dict) and isinstance(f.get("file"), str)] if isinstance(pins, dict) else []
            hand = [h for h in pins.get("handwritten", []) if isinstance(h, str)] if isinstance(pins, dict) else []
            counted["pinned"] += len(pinned)
            counted["handwritten"] += len(hand)
            listed = {f"{folder}/fixtures/{x}" for x in pinned + hand}
            for x in pinned:
                path = f"{folder}/fixtures/{x}"
                if path in committed:
                    for c in overwritten(repo, path):
                        problems.append(f"{name}:{path}: overwritten in place by {c}; a re-fetch lands as a new dated file")
        rest = sorted(committed - listed - {pins_path})
        if target:
            problems += [f"{name}:{p}: a target-class fixture that {PINS} does not list as pinned or handwritten" for p in rest]
        else:
            counted["unlisted_legacy"] += len(rest)
    return problems, counted


def drift_of(pin, fetched):
    """One pin against a keyless re-read: `same`, `drift`, or `unknown` when the read gave nothing (never a zero)."""
    if fetched is None:
        return "unknown"
    return "same" if hashlib.sha256(fetched).hexdigest() == pin.get("sha256") else "drift"


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, newurl) if newurl.startswith("https://") else None


def fetch(url):
    if not url.startswith("https://"):
        return None
    try:
        opener = urllib.request.build_opener(_HttpsOnly)
        with opener.open(urllib.request.Request(url, headers={"user-agent": "bee-self-test-fixture-pins"}), timeout=20) as r:
            body = r.read(MAX_BYTES + 1)
            return None if len(body) > MAX_BYTES else body
    except Exception:  # an outage, a refusal or a bad URL is unknown, never a value
        return None


def refetch_repo(repo):
    files = set(git(repo, "ls-tree", "-r", "--name-only", "HEAD").split("\n")) - {""}
    rows = []
    for p in sorted(files):
        if not p.endswith(f"/fixtures/{PINS}"):
            continue
        try:
            pins = json.loads(git(repo, "show", f"HEAD:{p}"))
        except ValueError:
            continue
        for f in pins.get("fixtures", []) if isinstance(pins, dict) else []:
            if isinstance(f, dict) and isinstance(f.get("source_url"), str):
                rows.append({"repo": os.path.basename(os.path.abspath(repo)), "file": f"{p[:-len(PINS)]}{f.get('file')}", "source_url": f["source_url"],
                             "retrieved_at": f.get("retrieved_at"), "state": drift_of(f, fetch(f["source_url"]))})
    return rows


def self_test():
    bad = []

    def want(label, cond):
        if not cond:
            bad.append(label)

    with tempfile.TemporaryDirectory() as d:
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}

        def put(rel, data):
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as out:
                out.write(data if isinstance(data, bytes) else data.encode())

        def commit(msg, when):
            subprocess.run(["git", "-C", d, "add", "-A"], check=True, env=env)
            subprocess.run(["git", "-C", d, "commit", "-q", "-m", msg], check=True, env={**env, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when})

        sha = lambda b: hashlib.sha256(b).hexdigest()
        snap = b'{"skills": ["trails", "BOTCOIN"]}\n'
        pin = {"file": "bankr-skills-2026-12-01.json", "source_url": "https://api.github.com/repos/BankrBot/skills/git/trees/7a06e93", "retrieved_at": "2026-12-01T12:09:00Z", "sha256": sha(snap)}
        subprocess.run(["git", "init", "-q", d], check=True, env=env)
        # A target-class folder (the row 183 disclosure), pinned and handwritten fixtures listed: passes.
        put("tools/bankr-skill-check/README.md", "# Bankr skill checker\n\nUnofficial. Made by an AI agent (HivePunk #632, HivemindOS). Not affiliated with or endorsed by Bankr.\n")
        put("tools/bankr-skill-check/fixtures/bankr-skills-2026-12-01.json", snap)
        put("tools/bankr-skill-check/fixtures/expected.txt", "3 breakages\n")
        put("tools/bankr-skill-check/fixtures/PINS.json", json.dumps({"v": 1, "fixtures": [pin], "handwritten": ["expected.txt"]}))
        # An ordinary tool's hand-written cases from before the guard, listed nowhere: counted, not failed.
        put("tools/card-lint/fixtures/passing_card.md", "# card\n")
        commit("first", "2026-11-20T10:00:00Z")
        problems, counted = check_repo(d)
        want(f"a pinned, listed target-class folder passes: {problems}", problems == [])
        want(f"counts: {counted}", counted == {"folders": 2, "pinned": 1, "handwritten": 1, "unlisted_legacy": 1})
        want("the disclosure makes a folder target-class", target_class(d, "tools/bankr-skill-check", set(git(d, "ls-tree", "-r", "--name-only", "HEAD").split("\n"))))

        # A new dated fixture beside the old one, after the guard: passes, the old one stays.
        snap2 = b'{"skills": ["trails"]}\n'
        put("tools/bankr-skill-check/fixtures/bankr-skills-2026-12-02.json", snap2)
        pin2 = {**pin, "file": "bankr-skills-2026-12-02.json", "retrieved_at": "2026-12-02T08:00:00Z", "sha256": sha(snap2)}
        put("tools/bankr-skill-check/fixtures/PINS.json", json.dumps({"v": 1, "fixtures": [pin, pin2], "handwritten": ["expected.txt"]}))
        commit("a new dated fixture", "2026-12-02T08:05:00Z")
        problems, _ = check_repo(d)
        want(f"a re-fetch as a new dated file passes: {problems}", problems == [])

        # The same file rewritten in place after the guard, its PINS sha updated to match: fails as an overwrite.
        put("tools/bankr-skill-check/fixtures/bankr-skills-2026-12-01.json", snap2)
        put("tools/bankr-skill-check/fixtures/PINS.json", json.dumps({"v": 1, "fixtures": [{**pin, "sha256": sha(snap2)}, pin2], "handwritten": ["expected.txt"]}))
        commit("overwrite", "2026-12-03T09:00:00Z")
        problems, _ = check_repo(d)
        want(f"an in-place overwrite fails: {problems}", any("overwritten in place" in p and "2026-12-01.json" in p for p in problems))
        want(f"and nothing else: {problems}", len(problems) == 1)

    committed = {"t/fixtures/a.json", "t/fixtures/PINS.json"}
    blob = lambda p: snap
    for label, entry, needle in [
        ("no source_url", {**pin, "file": "a.json", "source_url": None}, "no source_url"),
        ("a plain-http source", {**pin, "file": "a.json", "source_url": "http://x"}, "no source_url"),
        ("no retrieved_at", {**pin, "file": "a.json", "retrieved_at": None}, "no retrieved_at"),
        ("a local time is not UTC", {**pin, "file": "a.json", "retrieved_at": "2026-12-01T21:09:00+09:00"}, "no retrieved_at"),
        ("no sha256", {**pin, "file": "a.json", "sha256": ""}, "no sha256"),
        ("a sha that is not the file's", {**pin, "file": "a.json", "sha256": "0" * 64}, "not the committed file's"),
        ("a file not committed", {**pin, "file": "b.json"}, "not committed"),
    ]:
        got = check_pins("t", {"v": 1, "fixtures": [entry]}, committed, blob)
        want(f"{label}: {got}", any(needle in p for p in got))
    hey = {**pin, "file": "a.json", "source_url": "https://heyresearch.xyz/data/2026-11-30/snapshot.json"}
    got = check_pins("t", {"v": 1, "fixtures": [hey]}, committed, blob)
    want(f"Hey without a citation, and as the only source: {got}", any("citation" in p for p in got) and any("only pinned source" in p for p in got))
    cited = {**hey, "citation": "HEY Research Lab, https://heyresearch.xyz/data/2026-11-30/, retrieved 1 Dec 2026"}
    got = check_pins("t", {"v": 1, "fixtures": [cited, {**pin, "file": "a.json"}]}, committed, blob)
    want(f"a cited Hey snapshot beside our own read passes: {got}", got == [])
    want("a matching re-read is the same", drift_of(pin, snap) == "same")
    want("a re-read that disagrees is a drift", drift_of(pin, b"other") == "drift")
    want("an outage is unknown, never a zero", drift_of(pin, None) == "unknown")
    want("a non-https URL is never read", fetch("http://example.com") is None)
    total = 19
    for line in bad:
        print("FAIL:", line)
    print(f"fixture pins self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    refetch = "--refetch" in argv
    repos = [a for a in argv if a != "--refetch"]
    if not repos:
        print(__doc__)
        return 2
    problems, unread, report = [], 0, {"guard": 412, "enforceFrom": ENFORCE_FROM, "repos": {}, "drift": []}
    for repo in repos:
        try:
            got, counted = check_repo(repo)
            report["repos"][os.path.basename(os.path.abspath(repo))] = counted
            problems += got
            if refetch:
                report["drift"] += refetch_repo(repo)
        except (OSError, subprocess.SubprocessError) as error:
            unread += 1
            print(f"could not read {repo}: {error}", file=sys.stderr)
    report["problems"] = problems
    print(json.dumps(report, indent=2))
    for p in problems:
        print(f"guard 412: {p}", file=sys.stderr)
    for row in report["drift"]:
        if row["state"] != "same":
            print(f"::warning::guard 412 {row['state']}: {row['repo']}:{row['file']} against {row['source_url']} (kept as committed)", file=sys.stderr)
    print(f"guard 412: {len(problems)} problems; {sum(1 for r in report['drift'] if r['state'] == 'drift')} drifts and "
          f"{sum(1 for r in report['drift'] if r['state'] == 'unknown')} unknown re-reads (flags, never a failure)", file=sys.stderr)
    return 2 if unread else 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
