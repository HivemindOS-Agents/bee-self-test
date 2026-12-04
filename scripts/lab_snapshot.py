#!/usr/bin/env python3
"""A daily dated snapshot of the HiveOS Evidence Lab's JSON (2 Dec 2026 update, row 210 item 3; built 5 Dec 2026).

Once a day lab-snapshot.yml copies the Lab's public index files into lab-snapshots/<YYYY-MM-DD>/, beside a SHA256SUMS
file (the sha256sum format, so `sha256sum -c SHA256SUMS` checks it) and a CITATION.txt with the one-line citation and
the licence line. A day already written is never rewritten: the snapshot is a dated record, not a mirror.

The licence: LICENCE below is the one line every snapshot carries. HivemindOS chose CC BY 4.0 for the Lab's snapshots on
5 Dec 2026 (until then the line said none was chosen and reserved rights); changing it is a one-line change here, and
earlier snapshots keep the line they were published with (2026-12-04's says none was chosen).

  lab_snapshot.py run [DIR]      fetch, check each file is the Lab's JSON, write today's folder (exit 2 when a file
                                 could not be read or is not the Lab's: nothing is written)
  lab_snapshot.py --check [DIR]  every folder's files match its SHA256SUMS, and the newest is at most 2 days old
  lab_snapshot.py --self-test

Reads public pages only; runs no outside code; holds no key."""
import datetime, hashlib, json, pathlib, re, sys, urllib.error, urllib.request

LAB = "https://evidence.hivemindos.app"
FILES = {"index.v2.json": "hiveos.evidence-lab.index.v2", "index.json": None}  # name -> the `kind` it must carry (None: any JSON object)
OUT = "lab-snapshots"
STALE_DAYS = 2
LICENCE = "Licence: CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), chosen by HivemindOS on 5 Dec 2026."
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def citation(day, build):
    return (f"HiveOS Evidence Lab, daily snapshot of {LAB}/v1/watch/ taken {day} (UTC), Lab build {build or 'not recorded'}. "
            f"https://github.com/HivemindOS-Agents/bee-self-test/tree/main/{OUT}/{day}")


def http_read(url):
    req = urllib.request.Request(url, headers={"user-agent": "bee-self-test-lab-snapshot"})
    try:
        with urllib.request.urlopen(req, timeout=30) as a:
            return a.status, a.read(20_000_000)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, b""


def take(read, root, now):
    """(written folder or None, problems). Writes nothing unless every file reads as the Lab's JSON."""
    day = now.strftime("%Y-%m-%d")
    folder = pathlib.Path(root) / OUT / day
    if folder.exists():
        return None, []
    got, bad, build = {}, [], None
    for name, kind in FILES.items():
        status, body = read(f"{LAB}/v1/watch/{name}")
        try:
            doc = json.loads(body) if status == 200 else None
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or (kind and doc.get("kind") != kind):
            bad.append(f"{name}: HTTP {status}, not the Lab's JSON" + (f" (kind {kind})" if kind else ""))
            continue
        got[name] = body
        build = build or doc.get("build")
    if bad:
        return None, bad
    folder.mkdir(parents=True)
    for name, body in got.items():
        (folder / name).write_bytes(body)
    (folder / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in sorted(got.items())))
    (folder / "CITATION.txt").write_text(citation(day, build) + "\n" + LICENCE + "\n")
    return folder, []


def check(root, now):
    """Every dated folder's files match its SHA256SUMS and carry a citation; the newest is at most STALE_DAYS old."""
    base = pathlib.Path(root) / OUT
    days = sorted(p.name for p in base.iterdir() if p.is_dir() and DAY.match(p.name)) if base.is_dir() else []
    bad = []
    for d in days:
        folder = base / d
        try:
            sums = [l.split("  ", 1) for l in (folder / "SHA256SUMS").read_text().splitlines() if l.strip()]
        except OSError:
            bad.append(f"{d}: no SHA256SUMS")
            continue
        listed = set()
        for digest, name in sums:
            listed.add(name)
            p = folder / name
            if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
                bad.append(f"{d}/{name}: does not match its SHA256SUMS line")
        extra = {p.name for p in folder.iterdir()} - listed - {"SHA256SUMS", "CITATION.txt"}
        if extra:
            bad.append(f"{d}: files not in SHA256SUMS: {sorted(extra)}")
        if not (folder / "CITATION.txt").is_file():
            bad.append(f"{d}: no CITATION.txt")
    if not days:
        bad.append(f"no snapshot in {OUT}/")
    elif now - datetime.datetime.fromisoformat(days[-1] + "T00:00:00+00:00") > datetime.timedelta(days=STALE_DAYS + 1):
        bad.append(f"the newest snapshot is {days[-1]}, more than {STALE_DAYS} days old")
    return bad


def self_test():
    import shutil, tempfile
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    now = datetime.datetime(2026, 12, 6, 6, 30, tzinfo=datetime.timezone.utc)
    v2 = json.dumps({"kind": "hiveos.evidence-lab.index.v2", "build": "abc", "agents": []}).encode()
    v1 = json.dumps({"agents": []}).encode()
    good = lambda url: (200, v2) if url.endswith("index.v2.json") else (200, v1)
    d = pathlib.Path(tempfile.mkdtemp(prefix="lab-snapshot-"))
    try:
        folder, why = take(good, d, now)
        ok(folder is not None and why == [], f"a good day is written: {why}")
        sums = (folder / "SHA256SUMS").read_text()
        ok(f"{hashlib.sha256(v2).hexdigest()}  index.v2.json" in sums and f"{hashlib.sha256(v1).hexdigest()}  index.json" in sums, sums)
        cite = (folder / "CITATION.txt").read_text()
        ok("2026-12-06" in cite and "Lab build abc" in cite and cite.splitlines()[-1] == LICENCE, cite)
        ok(check(d, now) == [], f"a fresh, whole snapshot checks clean: {check(d, now)}")
        ok(take(good, d, now) == (None, []), "a day already written is never rewritten")
        (folder / "index.json").write_bytes(b'{"agents": [1]}')
        ok(check(d, now) == ["2026-12-06/index.json: does not match its SHA256SUMS line"], f"an edited file fails: {check(d, now)}")
        (folder / "index.json").write_bytes(v1)
        (folder / "extra.json").write_text("{}")
        ok(any("files not in SHA256SUMS" in b for b in check(d, now)), "an unlisted file fails")
        (folder / "extra.json").unlink()
        ok(any("more than 2 days old" in b for b in check(d, now + datetime.timedelta(days=4))), "a stale newest snapshot fails")
        later = now + datetime.timedelta(days=1)
        ok(take(lambda u: (200, b"<html>") if u.endswith("index.v2.json") else (200, v1), d, later) == (None, ["index.v2.json: HTTP 200, not the Lab's JSON (kind hiveos.evidence-lab.index.v2)"]), "an HTML answer writes nothing")
        ok(take(lambda u: (503, b""), d, later)[0] is None and not (d / OUT / "2026-12-07").exists(), "a 503 writes nothing")
        ok(check(pathlib.Path(tempfile.mkdtemp(prefix="lab-snapshot-empty-")), now) == [f"no snapshot in {OUT}/"], "no snapshot at all fails")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    for b in bad:
        print("FAIL", b)
    print(f"lab_snapshot self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    now = datetime.datetime.now(datetime.timezone.utc)
    root = argv[1] if len(argv) > 1 else "."
    if argv[:1] == ["run"]:
        folder, bad = take(http_read, root, now)
        for b in bad:
            print("FAIL", b)
        print(f"lab snapshot: {folder or ('nothing written' if bad else 'today is already written')}")
        return 2 if bad else 0
    if argv[:1] == ["--check"]:
        bad = check(root, now)
        for b in bad:
            print("FAIL", b)
        print(f"lab snapshot check: {len(bad)} problems")
        return 1 if bad else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
