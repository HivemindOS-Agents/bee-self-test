#!/usr/bin/env python3
"""The HiveOS Evidence Lab's pre-seed guards (2 Dec 2026 update, row 207, HB-148; guards 438 and 439).

Until the Lab is announced its outside list is a pre-seed: no Lab page may be indexable or in its sitemap, no entry that
could not run may be named, and a held entry's counts show only 7 days after the first note to its project. Notes run
on rules: none before the announcement, at most 5 a day, never the same text twice. The announcement day and the lint
patterns come from the Lab's own index (index.v2.json `preseed`, built from the monorepo's core
evidence-lab-preseed.ts); --check fails when the live patterns differ from the ones this guard was written for.

Guard 439's forbidden strings are never plain text in this repository (row 207, 5 Dec): scripts/lint_hashes.json holds
the sha256 of each forbidden phrase's lower-case words (salted, one space between words, an apostrophe as '), grouped
by how many words it has, and `lint` hashes every run of that many words in a line and matches. A rule marked `cased`
(a chain's name) matches only where its first word starts with a capital, as the core pattern does. The core patterns
themselves are compared by their digest (`core_lint_sha256`, the sha256 of the rows as compact JSON). A hash of a
short common phrase can be found again by trying phrases; this keeps the strings out of a search and a casual read,
not out of a determined one.

  lab_preseed.py --check            guard 438 and the notes half of 439, against the live Lab and this repository
  lab_preseed.py --lint-text FILE.. guard 439: the old holder-gate phrase, a hand read called "checked", a second
                                    chain's name; exit 1 on any hit (each printed with its file and line)
  lab_preseed.py --disclosure       guard 444 (row 210): the newest batch line has every funnel count, no source is above
                                    60% of the listed entries, a batch that added fewer than 10 with passed_not_added 0
                                    and fewer than 3 sources giving repositories fails loudly with its refused counts, and
                                    the pre-announcement reading prints the clean count against the minimum (25 clean, 10
                                    with an official handle; question 182's default) and each entry's missing items,
                                    and the announcement step's state (one floor; with a date set and reached, the
                                    clean count, never below 10, and the date used)
  lab_preseed.py --self-test        fixtures for all of them

The slight mentions (the Explorer's Lab link, the /agents page and the autonomy docs) are not checked here and are never
required to go. Reads public pages only; runs no outside code."""
import base64, datetime, hashlib, json, os, pathlib, re, sys, urllib.error, urllib.request

LAB = "https://evidence.hivemindos.app"
LEDGER = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-scouts/main/outside/lab-invites.jsonl"
PAGES = ["/", "/agents/", "/methodology/", "/sources/", "/corrections/", "/status/", "/about/", "/developers/"]
NOTES_PER_DAY = 5
HERE = pathlib.Path(__file__).resolve().parent
LINT_FILE = HERE / "lint_hashes.json"
LINT_FIXTURES = HERE.parent / "fixtures" / "lab-lint"
# A word: letters and digits, joined by an apostrophe or a hyphen inside it ("go-ahead" is one word, a slug's
# "x402-agent-hub" is one word, so a chain named inside a repository's slug never matches).
WORD = re.compile(r"[A-Za-z0-9]+(?:['-][A-Za-z0-9]+)*")


def _hashes():
    try:
        return json.loads(LINT_FILE.read_text())
    except (OSError, ValueError):
        return {}


def lint_digest(rows):
    """The digest core's lint rows are compared by: sha256 of [[kind, pattern, flags], ...] as compact JSON."""
    canon = json.dumps([[r.get("kind"), r.get("pattern"), r.get("flags")] if isinstance(r, dict) else list(r) for r in rows],
                       separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()


def lint(text, table=None):
    """Each hit as (kind, words). Raises RuntimeError when the hash table is missing: no table is never a clean pass."""
    table = table if table is not None else _hashes()
    rules, salt = table.get("rules") or [], table.get("salt") or ""
    if not rules or not salt:
        raise RuntimeError(f"guard 439's hash table {LINT_FILE.name} is missing or empty")
    words = [m.group(0) for m in WORD.finditer(text.replace("\u2019", "'"))]
    low = [w.lower() for w in words]
    out = []
    for rule in rules:
        for n, hashes in (rule.get("grams") or {}).items():
            n, hashes = int(n), set(hashes)
            for i in range(len(low) - n + 1):
                run = low[i:i + n]
                # A possessive on the last word still matches the bare name ("... on Liam's"), as core's \b does.
                tries = {" ".join(run)} | ({" ".join(run[:-1] + [run[-1][:-2]])} if run[-1].endswith("'s") else set())
                if any(hashlib.sha256((salt + t).encode()).hexdigest() in hashes for t in tries) and (not rule.get("cased") or words[i][:1].isupper()):
                    out.append((rule["kind"], " ".join(words[i:i + n])))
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


def check(read, root, now, lint_core=None):
    """Guard 438 and 439's notes rules. `read(url)` returns (status, headers dict lower-cased, body text). `lint_core`:
    the digest the live lint rows must have (default: lint_hashes.json's core_lint_sha256)."""
    bad = []
    status, _, body = read(f"{LAB}/v1/watch/index.v2.json")
    try:
        index = json.loads(body) if status == 200 else None
    except ValueError:
        index = None
    if not isinstance(index, dict) or not isinstance(index.get("preseed"), dict):
        return ["the Lab's index.v2.json was not read or carries no `preseed` block"]
    pre = index["preseed"]
    live_lint = [r for r in pre.get("lint") or [] if isinstance(r, dict)]
    if lint_digest(live_lint) != (lint_core if lint_core is not None else _hashes().get("core_lint_sha256")):
        bad.append("the Lab's lint patterns differ from the ones guard 439's hashes were made from (core evidence-lab-preseed.ts "
                   "EVIDENCE_LAB_PRESEED_LINT): make scripts/lint_hashes.json again from them")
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


SOURCE_SHARE_MOST = 0.6
MINIMUM = {"clean": 25, "official": 10, "floor": 10}
LANES = [("mcp-registry", r"mcp[ -]registry"), ("agentic-market", r"agentic[ .-]?market"), ("autonomo", r"autonomo"), ("bazaar", r"bazaar"),
         ("github-topics", r"github[ -]topic|topic search"), ("github-code", r"github[ -]code|code search"), ("erc-8004", r"erc-?8004"), ("awesome-lists", r"awesome")]


def announce_gate(clean, official, day, now):
    """Row 210's one floor (guard 444, corrected by the 3 Dec add-on): (open, line). The announcement step opens at 25 clean
    entries with 10 official handles. With an announcement date set (the Lab index's preseed.announced_on) and reached, it
    opens at the clean count instead, never below 10, and the line names the date used. No date: the floor alone (the
    owner set no date on 5 Dec 2026)."""
    if clean >= MINIMUM["clean"] and official >= MINIMUM["official"]:
        return True, f"announcement step: open ({clean} clean, {official} with an official handle; the minimum is {MINIMUM['clean']} and {MINIMUM['official']})"
    dated = isinstance(day, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", day)
    if not dated:
        return False, (f"announcement step: closed ({clean} clean, {official} with an official handle; no announcement date, so it opens at "
                       f"{MINIMUM['clean']} clean with {MINIMUM['official']} official handles)")
    if now < datetime.datetime.fromisoformat(day + "T00:00:00+00:00"):
        return False, (f"announcement step: closed until {day} (the date used), then it opens at the clean count if that is at least "
                       f"{MINIMUM['floor']}; {clean} clean now")
    if clean >= MINIMUM["floor"]:
        return True, f"announcement step: open at the clean count, {clean} (date used: {day}; never below {MINIMUM['floor']})"
    return False, f"announcement step: closed: {clean} clean, below {MINIMUM['floor']} even after the date used ({day})"


def lanes_of(source):
    """The lanes a seed entry's `source` names (core evidence-lab-disclosure.ts evidenceLabDisclosureLanesOf, same list)."""
    t = (source or "").lower()
    found = [name for name, pat in LANES if re.search(pat, t)]
    return found or ["not recorded"]


def disclosure(root, read, now=None):
    """Guard 444. Returns (problems, report lines); the last line is the announcement step's state (announce_gate)."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    root = pathlib.Path(root)
    bad, out = [], []
    seed = json.loads((root / "outside" / "seed.json").read_text()).get("entries", [])
    lines = []
    for l in (root / "outside" / "batches.jsonl").read_text().splitlines():
        try:
            lines.append(json.loads(l))
        except ValueError:
            continue
    batches = [b for b in lines if b.get("kind") in (None, "batch") and not b.get("skipped") and isinstance(b.get("batch"), int)]
    rescreens = [b for b in lines if b.get("kind") == "rescreen"]
    if batches:
        b = batches[-1]
        missing = [k for k in ("considered", "added", "refused", "sources") if k not in b]
        if missing:
            bad.append(f"batch {b.get('batch')} ({b.get('at')}): funnel count missing: {', '.join(missing)}")
        gave = [k for k, n in (b.get("repos_by_source") or {}).items() if isinstance(n, int) and n > 0]
        if int(b.get("added") or 0) < 10 and int(b.get("passed_not_added") or 0) == 0 and len(gave) < 3:
            bad.append(f"batch {b.get('batch')} added {b.get('added')} with none passed and left out, and {len(gave)} sources gave repositories "
                       f"({', '.join(gave) or 'none recorded'}); refused: {json.dumps(b.get('refused'), sort_keys=True)}")
    per = {}
    for e in seed:
        for lane in lanes_of(e.get("source")):
            per[lane] = per.get(lane, 0) + 1
    for lane, n in sorted(per.items(), key=lambda kv: -kv[1]):
        share = n / max(1, len(seed))
        out.append(f"source {lane}: {n} of {len(seed)} ({round(share * 100)}%)")
        if share > SOURCE_SHARE_MOST:
            bad.append(f"source {lane} holds {n} of {len(seed)} listed entries ({round(share * 100)}%), above {round(SOURCE_SHARE_MOST * 100)}%")
    # The pre-announcement reading: each entry's missing items, from this repository and the Lab's index.
    s, _, body = read(f"{LAB}/v1/watch/index.v2.json")
    try:
        lab = json.loads(body) if s == 200 else {}
        listed = (lab.get("outside") or []) if isinstance(lab, dict) else []
        day = ((lab.get("preseed") or {}) if isinstance(lab, dict) else {}).get("announced_on")
    except (ValueError, AttributeError):
        listed, day = [], None
    ci = {str(e.get("repo", "")).lower(): e.get("ci") for e in listed if isinstance(e, dict)}
    # An official handle from the seed, or the one the Lab read from the project's own page (row 187).
    handles = {str(e.get("repo", "")).lower() for e in listed if isinstance(e, dict) and e.get("official_handle")}
    promo = (rescreens[-1].get("entries") or {}) if rescreens else {}
    clean = official = 0
    for e in seed:
        repo = e["repo"]
        try:
            state = json.loads((root / "outside" / "results" / (repo.replace("/", "__") + ".json")).read_text()).get("state")
        except (OSError, ValueError):
            state = None
        has_official = (isinstance(e.get("official"), dict) and bool(e["official"].get("handle"))) or repo.lower() in handles
        c = ci.get(repo.lower())
        missing = [m for m, ok in (("name and handle", has_official), ("run result", state == "ran"), ("CI line", bool(c) and c != "not read"),
                                   ("criterion 8 reading", promo.get(repo) == "ok")) if not ok]
        out.append(f"  {repo}: {'clean' if not missing else 'missing ' + ', '.join(missing)}")
        if not missing:
            clean += 1
            official += 1 if has_official else 0
    out.append(f"clean outside entries: {clean} (with an official handle: {official}); minimum before announcing: {MINIMUM['clean']} clean, "
               f"{MINIMUM['official']} with a handle, never fewer than {MINIMUM['floor']} (question 182's default) -> "
               f"{'meets it' if clean >= MINIMUM['clean'] and official >= MINIMUM['official'] else 'below it'}")
    out.append(announce_gate(clean, official, day, now)[1])
    return bad, out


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
    # Stand-in rows for the index (the real patterns are not kept here); check() is given their digest.
    lint_rows = [{"kind": "holder gate", "pattern": "p1", "flags": "i"}, {"kind": "second chain", "pattern": "p2", "flags": ""}]
    core = lint_digest(lint_rows)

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
    def check_(*a):
        return check(*a, lint_core=core)
    ok(check_(site(), repo(), now) == [], f"a clean pre-seed passes: {check_(site(), repo(), now)}")
    ok(lint_digest([{"kind": k, "pattern": p, "flags": f} for k, p, f in [("a", "b", "")]]) == lint_digest([("a", "b", "")]), "the digest reads rows and tuples alike")
    r = check_(site(pages={f"{LAB}/robots.txt": (200, {}, "User-agent: *\nAllow: /\n\nSitemap: x\n"), f"{LAB}/sitemap.xml": (200, {}, "<url><loc>x</loc></url>" * 65)}), repo(), now)
    ok(any("names a sitemap" in b for b in r) and any("lists 65 URLs" in b for b in r), f"a sitemap before the announcement fails: {r}")
    r = check_(site(pages={f"{LAB}/agents/": (200, {}, '<meta name="robots" content="index, follow"/>')}), repo(), now)
    ok(r == ["/agents/: indexable before the announcement (no noindex meta or header)"], f"an indexable page fails: {r}")
    r = check_(site(pages={f"{LAB}/agents/": (200, {"x-robots-tag": "noindex"}, '<meta name="robots" content="index, follow"/>')}), repo(), now)
    ok(r == [], f"the header alone is a noindex: {r}")
    idx = {"preseed": {"announced_on": None, "lint": lint_rows}, "outside": [{"repo": "x/y", "state": "couldn't run"}]}
    ok(check_(site(index=idx), repo(), now) == ["the open index names a could-not-run entry: x/y"], "a could-not-run name fails")
    idx = {"preseed": {"announced_on": "2026-12-01", "lint": lint_rows}, "outside": [{"repo": "x/y", "state": "couldn't run"}]}
    ok(check_(site(index=idx, pages={f"{LAB}/sitemap.xml": (200, {}, "<loc>x</loc>")}), repo(), now) == [], "after the announcement: names, sitemap and index are allowed")
    idx = {"preseed": {"announced_on": None, "lint": lint_rows[:-1]}, "outside": []}
    ok(any("lint patterns" in b for b in check_(site(index=idx), repo(), now)), "patterns that drift from the Lab's fail")
    ok(check_(site(index={"outside": []}), repo(), now)[0].startswith("the Lab's index.v2.json"), "no preseed block fails")
    flipped = {"repo": "a/b", "commit": "a" * 40, "state": "ran", "held_from": "2026-11-27T18:00:00Z", "passed": 1, "failed": 1, "total": 2}
    ok(check_(site(), repo([flipped]), now) == ["a/b: a hold flipped to counts with no recorded first note"], "a flip without a note fails")
    noted = dict(flipped, first_note_at="2026-12-11T08:20:00Z")
    led = json.dumps({"repo": "a/b", "at": "2026-12-11T08:20:00Z", "issue": "https://github.com/a/b/issues/1", "commit": "a" * 40})
    idx = {"preseed": {"announced_on": "2026-12-10", "lint": lint_rows}, "outside": []}
    ok(check_(site(index=idx, pages={LEDGER: (200, {}, led + "\n")}), repo([noted]), datetime.datetime(2026, 12, 19, tzinfo=datetime.timezone.utc)) == [], "a flip after a recorded note passes")
    early = json.dumps({"repo": "a/b", "at": "2026-12-03T08:20:00Z", "issue": "https://x/1"})
    r = check_(site(pages={LEDGER: (200, {}, early + "\n")}), repo(), now)
    ok(r == ["a note to a/b at 2026-12-03T08:20:00Z, before the announcement"], f"a note before the announcement fails: {r}")
    six = "\n".join(json.dumps({"repo": f"o/{i}", "at": "2026-12-11T08:20:00Z", "issue": "https://x", "text_sha256": "s" if i < 2 else str(i)}) for i in range(6))
    r = check_(site(index=idx, pages={LEDGER: (200, {}, six)}), repo(), datetime.datetime(2026, 12, 12, tzinfo=datetime.timezone.utc))
    ok("2026-12-11: 6 notes in a day (at most 5)" in r and "identical note text sent to o/0, o/1" in r, f"six a day and identical text fail: {r}")
    # Guard 439's lint (row 207): the forbidden strings come from base64 fixtures, never plain text here.
    table = _hashes()
    ok(table.get("core_lint_sha256") and table.get("rules"), f"{LINT_FILE.name} holds the core digest and the rules")
    try:
        cases = json.loads(base64.b64decode((LINT_FIXTURES / "cases.b64").read_text()).decode())
        for c in cases:
            got = sorted(k for k, _ in lint(c["text"]))
            ok(got == sorted(c["kinds"]), f"lint case {cases.index(c) + 1}: {got}, want {sorted(c['kinds'])}")
        d = pathlib.Path(tempfile.mkdtemp(prefix="lab-lint-"))
        (d / "planted.txt").write_bytes(base64.b64decode((LINT_FIXTURES / "planted.b64").read_text()))
        hits = lint_files([str(d / "planted.txt")])
        ok(len(hits) == 1 and hits[0].startswith(f"{d / 'planted.txt'}:1: second chain: "), f"the planted word fails, named by file and line: {len(hits)} hits")
        ok(lint_files([str(LINT_FIXTURES / "clean.txt")]) == [], "the clean line passes")
    except RuntimeError as e:
        ok(False, f"the lint could not run: {e}")
    try:
        lint("x", {"rules": [], "salt": ""})
        ok(False, "no hash table is never a clean pass")
    except RuntimeError:
        ok(True, "")
    # Guard 444.
    d = pathlib.Path(tempfile.mkdtemp(prefix="lab-disclosure-"))
    (d / "outside" / "results").mkdir(parents=True)
    seed = {"entries": [{"repo": "a/one", "source": "MCP Registry x402 + Base screen, 2026-11-27", "official": {"handle": "@a"}},
                        {"repo": "b/two", "source": "mcp-registry screen, 2026-12-02"}, {"repo": "c/three", "source": "bazaar screen, 2026-12-09"}]}
    (d / "outside" / "seed.json").write_text(json.dumps(seed))
    (d / "outside" / "results" / "a__one.json").write_text(json.dumps({"state": "ran"}))
    (d / "outside" / "results" / "b__two.json").write_text(json.dumps({"state": "held"}))
    (d / "outside" / "batches.jsonl").write_text("\n".join([
        json.dumps({"at": "2026-12-09T09:00:00Z", "batch": 2, "considered": 40, "added": 2, "passed_not_added": 0, "refused": {"base": 38}, "sources": {"mcp-registry": "read"}, "repos_by_source": {"mcp-registry": 40, "bazaar": 0}}),
        json.dumps({"at": "2026-12-09T09:10:00Z", "kind": "rescreen", "entries": {"a/one": "ok", "b/two": "ok", "c/three": "token promo"}})]) + "\n")
    idx = {"outside": [{"repo": "a/one", "ci": {"succeeded": 1, "total": 1}}, {"repo": "b/two", "ci": "not read"}]}
    r, out = disclosure(d, site(index=idx))
    ok(any("source mcp-registry holds 2 of 3" in b for b in r), f"a source above 60% fails: {r}")
    ok(any(b.startswith("batch 2 added 2 with none passed and left out, and 1 sources gave repositories (mcp-registry)") and '"base": 38' in b for b in r), f"a thin batch fails loudly with its refused counts: {r}")
    ok("  a/one: clean" in out and "  b/two: missing name and handle, run result, CI line" in out and "  c/three: missing name and handle, run result, CI line, criterion 8 reading" in out, f"each entry's missing items: {out}")
    ok(out[-2].startswith("clean outside entries: 1 (with an official handle: 1)") and out[-2].endswith("below it"), out[-2])
    ok(out[-1].startswith("announcement step: closed (1 clean") and "no announcement date" in out[-1], out[-1])
    # Row 210's one floor (3 Dec add-on): 25 clean with 10 official, or with a date reached the clean count, never below 10.
    t = datetime.datetime(2026, 12, 20, tzinfo=datetime.timezone.utc)
    ok(announce_gate(24, 24, None, t)[0] is False, "24 clean, no date: closed")
    ok(announce_gate(25, 9, None, t)[0] is False, "25 clean with 9 official, no date: closed")
    ok(announce_gate(25, 10, None, t)[0] is True, "25 clean with 10 official: open")
    g = announce_gate(24, 3, "2026-12-15", t)
    ok(g[0] is True and "2026-12-15" in g[1], f"24 with a date reached: open, and the date used is printed: {g}")
    ok(announce_gate(9, 9, "2026-12-15", t)[0] is False, "9 with a date: closed (never below 10)")
    g = announce_gate(24, 3, "2026-12-30", t)
    ok(g[0] is False and "2026-12-30" in g[1], f"a date not reached yet: closed until then: {g}")
    (d / "outside" / "batches.jsonl").write_text(json.dumps({"at": "2026-12-09T09:00:00Z", "batch": 2, "added": 2}) + "\n")
    ok(any("funnel count missing: considered, refused, sources" in b for b in disclosure(d, site(index=idx))[0]), "a missing funnel count fails")
    ok(lanes_of("mcp-registry + bazaar screen") == ["mcp-registry", "bazaar"] and lanes_of(None) == ["not recorded"], "lanes")
    for b in bad:
        print("FAIL", b)
    print(f"lab_preseed self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--lint-text"]:
        try:
            bad = lint_files(argv[1:])
        except RuntimeError as e:
            print(f"STOP: {e}")
            return 2
        for b in bad:
            print(b)
        print(f"lab_preseed lint: {len(argv) - 1} files, {len(bad)} hits")
        return 1 if bad else 0
    if argv[:1] == ["--disclosure"]:
        bad, out = disclosure(".", http_read)
        for line in out:
            print(line)
        for b in bad:
            print("FAIL", b)
        print(f"lab_preseed disclosure: {len(bad)} problems")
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
