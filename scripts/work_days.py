#!/usr/bin/env python3
"""Each agent's dated work log is append-only and its day's hash matches it (3 Dec 2026 add-on, Part 4 ID 16).

The host freezes each closed UTC day of an agent's public work log as a day file (HB-053:
agents.hivemindos.app/agents/<n>/log/<day>.jsonl, canonical JSON lines, created once and never rewritten) and writes
its sha256, bytes and line count into the agent's L1 draft (`work_log`): at bee-scouts watch/audit/<n>/<day>.json from
5 Dec 2026 (ID 15), and before that at evidence-lab/l1/<day>.json in the agent's own repository, where those stay. This
reads the newest DAYS L1 drafts of each agent from both places (a day in bee-scouts counts over the same day at the old
path), fetches the day file each names, and checks it from the outside:

  - its sha256, bytes and line count are the ones the L1 draft recorded, so a day file with an earlier line rewritten,
    dropped or added after the day closed fails (the fixture below rewrites one);
  - its lines are in the order they happened (`at` never goes back), as an append-only log is.

The Base receipt of that hash is the L1 draft's own field and is checked by the Lab, not here.

  work_days.py [--scouts DIR] DIR...   clones of hivepunk-<n> (and of bee-scouts); exit 1 on a mismatch, 2 when no
                                       day file could be read at all
  work_days.py --self-test

Reads public files only; runs no outside code; holds no key."""
import hashlib, json, os, pathlib, re, sys, urllib.error, urllib.request

DAYS = 7
URI = re.compile(r"^https://agents\.hivemindos\.app/agents/(\d{1,6})/log/(\d{4}-\d{2}-\d{2})\.jsonl$")


def http_read(url):
    req = urllib.request.Request(url, headers={"user-agent": "bee-self-test-work-days"})
    try:
        with urllib.request.urlopen(req, timeout=20) as a:
            return a.status, a.read(2_000_000)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, b""


def day_problems(l1, body):
    """What is wrong with one day file against its L1 draft's work_log; [] when it holds."""
    log = l1.get("work_log") if isinstance(l1, dict) else None
    if not isinstance(log, dict):
        return ["the L1 draft has no work_log"]
    bad = []
    if hashlib.sha256(body).hexdigest() != str(log.get("sha256") or "").lower().removeprefix("0x"):
        bad.append("its sha256 is not the one the L1 draft recorded (a line was rewritten, dropped or added after the day closed)")
    if isinstance(log.get("bytes"), int) and log["bytes"] != len(body):
        bad.append(f"{len(body)} bytes, the L1 draft says {log['bytes']}")
    lines = [l for l in body.decode("utf-8", "replace").split("\n") if l.strip()]
    if isinstance(log.get("entries"), int) and log["entries"] != len(lines):
        bad.append(f"{len(lines)} lines, the L1 draft says {log['entries']}")
    last = None
    for n, line in enumerate(lines, 1):
        try:
            at = json.loads(line).get("at")
        except (ValueError, AttributeError):
            bad.append(f"line {n} is not a JSON object")
            continue
        if isinstance(at, (int, float)):
            if last is not None and at < last:
                bad.append(f"line {n} is older than the line before it: the log is not in the order it was written")
            last = at
    return bad


def drafts_of(repo, scouts=None, days=DAYS):
    """The newest `days` L1 drafts of one agent, by day: its own repository's evidence-lab/l1/, then bee-scouts'
    watch/audit/<n>/ over them."""
    by_day = {}
    folder = pathlib.Path(repo) / "evidence-lab" / "l1"
    for p in folder.glob("*.json") if folder.is_dir() else []:
        by_day[p.stem] = p
    agent = re.search(r"(\d{1,6})$", pathlib.Path(repo).name)
    audit = pathlib.Path(scouts) / "watch" / "audit" / agent.group(1) if scouts and agent else None
    for p in audit.glob("*.json") if audit and audit.is_dir() else []:
        by_day[p.stem] = p
    return [by_day[k] for k in sorted(by_day)][-days:]


def check(repos, read, days=DAYS, scouts=None):
    """(problems, notes, files read)."""
    bad, notes, seen = [], [], 0
    for repo in repos:
        name = pathlib.Path(repo).name
        drafts = drafts_of(repo, scouts, days)
        if not drafts:
            notes.append(f"{name}: no L1 drafts")
            continue
        for path in drafts:
            try:
                l1 = json.loads(path.read_text())
            except (OSError, ValueError):
                bad.append(f"{name} {path.name}: the L1 draft does not parse")
                continue
            uri = str(((l1.get("work_log") or {}) if isinstance(l1, dict) else {}).get("uri") or "")
            m = URI.match(uri)
            if not m or m.group(2) != path.stem:
                bad.append(f"{name} {path.name}: work_log.uri {uri[:120]!r} is not that day's file on agents.hivemindos.app")
                continue
            status, body = read(uri)
            if status != 200:
                notes.append(f"{name} {path.stem}: the day file was not read (HTTP {status})")
                continue
            seen += 1
            for p in day_problems(l1, body):
                bad.append(f"{name} {path.stem}: {p}")
            if not day_problems(l1, body):
                notes.append(f"{name} {path.stem}: matches ({len(body)} bytes)")
    return bad, notes, seen


def self_test():
    import shutil, tempfile
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    lines = [{"at": 1000, "for": "owner", "text": "one"}, {"at": 2000, "for": "owner", "text": "two"}, {"at": 3000, "for": "owner", "text": "three"}]
    body = ("\n".join(json.dumps(l, separators=(",", ":")) for l in lines) + "\n").encode()
    uri = "https://agents.hivemindos.app/agents/547/log/2026-12-03.jsonl"
    l1 = {"day": "2026-12-03", "work_log": {"uri": uri, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body), "entries": 3, "hashAlg": "sha256"}}
    ok(day_problems(l1, body) == [], f"the day file as frozen holds: {day_problems(l1, body)}")
    rewritten = body.replace(b'"text":"one"', b'"text":"uno"')
    ok(any("sha256" in p for p in day_problems(l1, rewritten)), "an earlier line rewritten fails")
    dropped = b"\n".join(body.split(b"\n")[1:])
    got = day_problems(l1, dropped)
    ok(any("sha256" in p for p in got) and any("2 lines" in p for p in got), f"a dropped line fails: {got}")
    swapped = [lines[1], lines[0], lines[2]]
    sbody = ("\n".join(json.dumps(l, separators=(",", ":")) for l in swapped) + "\n").encode()
    l1s = {"work_log": {**l1["work_log"], "sha256": hashlib.sha256(sbody).hexdigest()}}
    ok(any("older than the line before it" in p for p in day_problems(l1s, sbody)), "lines out of order fail even when the hash was taken of them")
    ok(day_problems({}, body) == ["the L1 draft has no work_log"], "no work_log")
    d = pathlib.Path(tempfile.mkdtemp(prefix="work-days-"))
    try:
        (d / "hivepunk-547" / "evidence-lab" / "l1").mkdir(parents=True)
        (d / "hivepunk-547" / "evidence-lab" / "l1" / "2026-12-03.json").write_text(json.dumps(l1))
        got = check([d / "hivepunk-547"], lambda u: (200, body))
        ok(got[0] == [] and got[2] == 1, f"a repository whose day file matches: {got}")
        got = check([d / "hivepunk-547"], lambda u: (200, rewritten))
        ok(len(got[0]) == 1 and got[0][0].startswith("hivepunk-547 2026-12-03: its sha256"), f"a rewritten day file fails: {got}")
        got = check([d / "hivepunk-547"], lambda u: (503, b""))
        ok(got[0] == [] and got[2] == 0, f"an unread day file is a note, not a pass: {got}")
        (d / "hivepunk-547" / "evidence-lab" / "l1" / "2026-12-04.json").write_text(json.dumps({"work_log": {"uri": "https://evil.example/log/2026-12-04.jsonl"}}))
        got = check([d / "hivepunk-547"], lambda u: (200, body))
        ok(any("is not that day's file" in b for b in got[0]), f"a day file elsewhere fails: {got}")
        # ID 15 (5 Dec 2026): drafts are written to bee-scouts watch/audit/<n>/<day>.json; both places are read, a day in
        # bee-scouts counting over the same day at the old path.
        (d / "hivepunk-547" / "evidence-lab" / "l1" / "2026-12-04.json").unlink()
        scouts = d / "bee-scouts"
        (scouts / "watch" / "audit" / "547").mkdir(parents=True)
        uri5 = uri.replace("2026-12-03", "2026-12-05")
        (scouts / "watch" / "audit" / "547" / "2026-12-05.json").write_text(json.dumps({"day": "2026-12-05", "work_log": {**l1["work_log"], "uri": uri5}}))
        (scouts / "watch" / "audit" / "547" / "2026-12-03.json").write_text(json.dumps({"day": "2026-12-03", "work_log": {**l1["work_log"], "sha256": "0" * 64}}))
        asked = []
        got = check([d / "hivepunk-547"], lambda u: (asked.append(u), (200, body))[1], scouts=scouts)
        ok(sorted(asked) == [uri, uri5] and got[2] == 2, f"both places are read, one day once: {asked} {got}")
        ok(len(got[0]) == 1 and got[0][0].startswith("hivepunk-547 2026-12-03: its sha256"), f"bee-scouts' copy of a day is the one checked: {got}")
        (d / "hivepunk-632").mkdir()
        got = check([d / "hivepunk-632"], lambda u: (200, body), scouts=scouts)
        ok(got[0] == [] and got[1] == ["hivepunk-632: no L1 drafts"], f"an agent with neither: {got}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    for b in bad:
        print("FAIL", b)
    print(f"work_days self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    scouts = None
    if argv[:1] == ["--scouts"]:
        scouts, argv = (argv[1] if len(argv) > 1 else ""), argv[2:]
        if not os.path.isdir(scouts):
            print(f"STOP the bee-scouts checkout {scouts!r} could not be read", file=sys.stderr)
            return 2
    repos = [a for a in argv if os.path.isdir(a)]
    if not repos:
        print(__doc__, file=sys.stderr)
        return 2
    bad, notes, seen = check(repos, http_read, scouts=scouts)
    for n in notes:
        print(n)
    for b in bad:
        print("FAIL", b)
    print(f"work days: {seen} day files read, {len(bad)} problems")
    if bad:
        return 1
    return 0 if seen else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
