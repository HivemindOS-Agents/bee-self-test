#!/usr/bin/env python3
"""The HiveOS Evidence Lab's pre-seed guards (2 Dec 2026 update, row 207, HB-148; guards 438 and 439).

Until the Lab is announced its outside list is a pre-seed: no Lab page may be indexable or in its sitemap, no entry that
could not run may be named, and a held entry's counts show only 7 days after the first note to its project. Notes run
on rules: none before the announcement, at most 5 a day, never the same text twice. The announcement day and the lint
patterns come from the Lab's own index (index.v2.json `preseed`, built from the monorepo's core
evidence-lab-preseed.ts); this file keeps a copy of the patterns and fails when the two differ.

  lab_preseed.py --check            guard 438 and the notes half of 439, against the live Lab and this repository
  lab_preseed.py --lint-text FILE.. guard 439: the old holder-gate phrase, a hand read called "checked", a second
                                    chain's name; exit 1 on any hit (each printed with its file and line)
  lab_preseed.py --self-test        fixtures for both

The slight mentions (the Explorer's Lab link, the /agents page and the autonomy docs) are not checked here and are never
required to go. Reads public pages only; runs no outside code."""
import datetime, json, os, pathlib, re, sys, urllib.error, urllib.request

LAB = "https://evidence.hivemindos.app"
LEDGER = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-scouts/main/outside/lab-invites.jsonl"
PAGES = ["/", "/agents/", "/methodology/", "/sources/", "/corrections/", "/status/", "/about/", "/developers/"]
NOTES_PER_DAY = 5
# The same list as core evidence-lab-preseed.ts EVIDENCE_LAB_PRESEED_LINT (kind, pattern, flags); --check compares the
# copy the live index publishes. Not GitChecker's exact strings, which are not in this repository.
LINT = [
    ("holder gate", "\\b(?:Liam|the holder|the owner|a holder)['’]s (?:yes|approval|go-ahead|say-so)\\b", "i"),
    ("holder gate", "\\bwaits? (?:on|for) (?:Liam|the holder|the owner|a holder)\\b", "i"),
    ("holder gate", "\\b(?:the )?holder (?:decides|approves|chooses|signs off)\\b", "i"),
    ("hand read called checked", "\\b(?:hand[- ]checked|checked by hand|checked it ourselves|we checked)\\b", "i"),
    ("hand read called checked", "\\bchecked by (?:us|Hive|HiveOS|HivemindOS|GitChecker)\\b", "i"),
    ("second chain", "\\b(?:Solana|Arbitrum|Optimism|Polygon|Avalanche|BNB Chain|Ethereum mainnet|Sui|Aptos|Tron)\\b", ""),
]


def _re(pattern, flags):
    return re.compile(pattern, re.I if "i" in flags else 0)


def lint(text):
    """Each hit as (kind, words)."""
    out = []
    for kind, pattern, flags in LINT:
        m = _re(pattern, flags).search(text)
        if m:
            out.append((kind, m.group(0)))
    return out


def lint_files(paths):
    bad = []
    for p in paths:
        try:
            lines = pathlib.Path(p).read_text(errors="replace").splitlines()
        except OSError as e:
            bad.append(f"{p}: not read ({e.__class__.__name__})")
            continue
        for n, line in enumerate(lines, 1):
            for kind, words in lint(line):
                bad.append(f"{p}:{n}: {kind}: {words!r}")
    return bad


def preseed_now(preseed, now):
    """True while no announcement day is set or it has not begun (UTC)."""
    day = (preseed or {}).get("announced_on")
    if not isinstance(day, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        return True
    return now < datetime.datetime.fromisoformat(day + "T00:00:00+00:00")


def check(read, root, now):
    """Guard 438 and 439's notes rules. `read(url)` returns (status, headers dict lower-cased, body text)."""
    bad = []
    status, _, body = read(f"{LAB}/v1/watch/index.v2.json")
    try:
        index = json.loads(body) if status == 200 else None
    except ValueError:
        index = None
    if not isinstance(index, dict) or not isinstance(index.get("preseed"), dict):
        return ["the Lab's index.v2.json was not read or carries no `preseed` block"]
    pre = index["preseed"]
    live_lint = [(r.get("kind"), r.get("pattern"), r.get("flags")) for r in pre.get("lint") or [] if isinstance(r, dict)]
    if live_lint != LINT:
        bad.append("the lint patterns here differ from the Lab's (core evidence-lab-preseed.ts EVIDENCE_LAB_PRESEED_LINT)")
    pre_now = preseed_now(pre, now)
    if pre_now:
        s, _, robots = read(f"{LAB}/robots.txt")
        if s != 200 or not re.search(r"^Allow: /$", robots, re.M):
            bad.append("robots.txt must allow reading, so a crawler sees the noindex")
        if re.search(r"^Sitemap:", robots, re.M):
            bad.append("robots.txt names a sitemap before the announcement")
        s, _, sitemap = read(f"{LAB}/sitemap.xml")
        if "<loc>" in sitemap:
            bad.append(f"the Lab's sitemap lists {sitemap.count('<loc>')} URLs before the announcement")
        for page in PAGES:
            s, headers, html = read(LAB + page)
            meta = re.search(r'<meta name="robots" content="([^"]*)"', html)
            noindex = "noindex" in (headers.get("x-robots-tag") or "").lower() or bool(meta and "noindex" in meta.group(1).lower())
            if s != 200:
                bad.append(f"{page}: answered {s}")
            elif not noindex:
                bad.append(f"{page}: indexable before the announcement (no noindex meta or header)")
        for e in index.get("outside") or []:
            if isinstance(e, dict) and e.get("state") == "couldn't run":
                bad.append(f"the open index names a could-not-run entry: {e.get('repo')}")
    # Holds: a held entry never flips to counts without a recorded first note that reached the project.
    notes = notes_of(read)
    for f in sorted((pathlib.Path(root) / "outside" / "results").glob("*.json")):
        try:
            r = json.loads(f.read_text())
        except ValueError:
            continue
        if r.get("state") == "ran" and r.get("held_from"):
            note = r.get("first_note_at")
            reached = [n for n in notes if str(n.get("repo", "")).lower() == str(r.get("repo", "")).lower() and n.get("issue")
                       and (not n.get("commit") or n.get("commit") == r.get("commit"))]
            if not note or not reached:
                bad.append(f"{r.get('repo')}: a hold flipped to counts with no recorded first note")
    # Notes: none before the announcement, at most 5 a day, never the same text twice.
    days, texts = {}, {}
    for n in notes:
        at = str(n.get("at") or "")
        if not re.match(r"\d{4}-\d{2}-\d{2}", at):
            continue
        if preseed_now(pre, datetime.datetime.fromisoformat(at[:19].replace("Z", "") + "+00:00")):
            bad.append(f"a note to {n.get('repo')} at {at}, before the announcement")
        days[at[:10]] = days.get(at[:10], 0) + 1
        if n.get("text_sha256"):
            texts.setdefault(n["text_sha256"], []).append(n.get("repo"))
    bad += [f"{d}: {c} notes in a day (at most {NOTES_PER_DAY})" for d, c in sorted(days.items()) if c > NOTES_PER_DAY]
    bad += [f"identical note text sent to {', '.join(map(str, rs))}" for rs in texts.values() if len(rs) > 1]
    return bad


def notes_of(read):
    s, _, body = read(LEDGER)
    rows = []
    for line in (body if s == 200 else "").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict):
            rows.append(r)
    return rows


def http_read(url):
    req = urllib.request.Request(url, headers={"user-agent": "bee-self-test-lab-preseed"})
    try:
        with urllib.request.urlopen(req, timeout=20) as a:
            return a.status, {k.lower(): v for k, v in a.headers.items()}, a.read(3_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {}, ""
    except Exception:
        return 0, {}, ""


def self_test():
    import tempfile
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    now = datetime.datetime(2026, 12, 7, 9, 0, tzinfo=datetime.timezone.utc)
    lint_rows = [{"kind": k, "pattern": p, "flags": f} for k, p, f in LINT]

    def site(**over):
        pages = {f"{LAB}{p}": (200, {}, '<html><meta name="robots" content="noindex, follow"/></html>') for p in PAGES}
        pages[f"{LAB}/robots.txt"] = (200, {}, "User-agent: *\nAllow: /\n")
        pages[f"{LAB}/sitemap.xml"] = (200, {}, '<?xml version="1.0"?><urlset></urlset>')
        index = {"preseed": {"preseed": True, "announced_on": None, "lint": lint_rows}, "outside": [{"repo": "a/b", "state": "ran"}, {"repo": "c/d", "state": "held"}]}
        pages[f"{LAB}/v1/watch/index.v2.json"] = (200, {}, json.dumps(over.pop("index", index)))
        pages[LEDGER] = (404, {}, "")
        pages.update(over.pop("pages", {}))
        return lambda url: pages.get(url, (404, {}, ""))

    def repo(results=()):
        d = pathlib.Path(tempfile.mkdtemp(prefix="lab-preseed-"))
        (d / "outside" / "results").mkdir(parents=True)
        for r in results:
            (d / "outside" / "results" / (r["repo"].replace("/", "__") + ".json")).write_text(json.dumps(r))
        return d
    ok(check(site(), repo(), now) == [], f"a clean pre-seed passes: {check(site(), repo(), now)}")
    r = check(site(pages={f"{LAB}/robots.txt": (200, {}, "User-agent: *\nAllow: /\n\nSitemap: x\n"), f"{LAB}/sitemap.xml": (200, {}, "<url><loc>x</loc></url>" * 65)}), repo(), now)
    ok(any("names a sitemap" in b for b in r) and any("lists 65 URLs" in b for b in r), f"a sitemap before the announcement fails: {r}")
    r = check(site(pages={f"{LAB}/agents/": (200, {}, '<meta name="robots" content="index, follow"/>')}), repo(), now)
    ok(r == ["/agents/: indexable before the announcement (no noindex meta or header)"], f"an indexable page fails: {r}")
    r = check(site(pages={f"{LAB}/agents/": (200, {"x-robots-tag": "noindex"}, '<meta name="robots" content="index, follow"/>')}), repo(), now)
    ok(r == [], f"the header alone is a noindex: {r}")
    idx = {"preseed": {"announced_on": None, "lint": lint_rows}, "outside": [{"repo": "x/y", "state": "couldn't run"}]}
    ok(check(site(index=idx), repo(), now) == ["the open index names a could-not-run entry: x/y"], "a could-not-run name fails")
    idx = {"preseed": {"announced_on": "2026-12-01", "lint": lint_rows}, "outside": [{"repo": "x/y", "state": "couldn't run"}]}
    ok(check(site(index=idx, pages={f"{LAB}/sitemap.xml": (200, {}, "<loc>x</loc>")}), repo(), now) == [], "after the announcement: names, sitemap and index are allowed")
    idx = {"preseed": {"announced_on": None, "lint": lint_rows[:-1]}, "outside": []}
    ok(any("lint patterns" in b for b in check(site(index=idx), repo(), now)), "patterns that drift from the Lab's fail")
    ok(check(site(index={"outside": []}), repo(), now)[0].startswith("the Lab's index.v2.json"), "no preseed block fails")
    flipped = {"repo": "a/b", "commit": "a" * 40, "state": "ran", "held_from": "2026-11-27T18:00:00Z", "passed": 1, "failed": 1, "total": 2}
    ok(check(site(), repo([flipped]), now) == ["a/b: a hold flipped to counts with no recorded first note"], "a flip without a note fails")
    noted = dict(flipped, first_note_at="2026-12-11T08:20:00Z")
    led = json.dumps({"repo": "a/b", "at": "2026-12-11T08:20:00Z", "issue": "https://github.com/a/b/issues/1", "commit": "a" * 40})
    idx = {"preseed": {"announced_on": "2026-12-10", "lint": lint_rows}, "outside": []}
    ok(check(site(index=idx, pages={LEDGER: (200, {}, led + "\n")}), repo([noted]), datetime.datetime(2026, 12, 19, tzinfo=datetime.timezone.utc)) == [], "a flip after a recorded note passes")
    early = json.dumps({"repo": "a/b", "at": "2026-12-03T08:20:00Z", "issue": "https://x/1"})
    r = check(site(pages={LEDGER: (200, {}, early + "\n")}), repo(), now)
    ok(r == ["a note to a/b at 2026-12-03T08:20:00Z, before the announcement"], f"a note before the announcement fails: {r}")
    six = "\n".join(json.dumps({"repo": f"o/{i}", "at": "2026-12-11T08:20:00Z", "issue": "https://x", "text_sha256": "s" if i < 2 else str(i)}) for i in range(6))
    r = check(site(index=idx, pages={LEDGER: (200, {}, six)}), repo(), datetime.datetime(2026, 12, 12, tzinfo=datetime.timezone.utc))
    ok("2026-12-11: 6 notes in a day (at most 5)" in r and "identical note text sent to o/0, o/1" in r, f"six a day and identical text fail: {r}")
    # Guard 439's lint.
    ok([k for k, _ in lint("Outside issues wait on Liam's yes before the first one.")] == ["holder gate", "holder gate"], "the old holder-gate phrase")
    ok([k for k, _ in lint("We checked all 18 entries by hand on 2 Dec.")] == ["hand read called checked"], "a hand read called checked")
    ok([k for k, _ in lint("Listed on Solana and Base.")] == ["second chain"], "a second chain")
    ok(lint("ak10082247-max/x402-solana-base-sniper-bot, read by hand on Dec 2, 2026") == [], "a slug and the right wording pass")
    d = pathlib.Path(tempfile.mkdtemp(prefix="lab-lint-"))
    (d / "row.md").write_text("fine line\nthe holder decides when notes go\n")
    ok(lint_files([str(d / "row.md")]) == [f"{d / 'row.md'}:2: holder gate: 'the holder decides'"], f"file lint names file and line: {lint_files([str(d / 'row.md')])}")
    for b in bad:
        print("FAIL", b)
    print(f"lab_preseed self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--lint-text"]:
        bad = lint_files(argv[1:])
        for b in bad:
            print(b)
        print(f"lab_preseed lint: {len(argv) - 1} files, {len(bad)} hits")
        return 1 if bad else 0
    if argv[:1] == ["--check"]:
        bad = check(http_read, ".", datetime.datetime.now(datetime.timezone.utc))
        for b in bad:
            print("FAIL", b)
        print(f"lab_preseed check: {len(bad)} problems")
        return 1 if bad else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
