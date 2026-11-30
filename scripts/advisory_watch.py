#!/usr/bin/env python3
"""Row 144 (30 Nov 2026 update, section 81.4; clause on HB-088 and 25 Nov row 101): an empty reviewed-advisory feed is
not an all-clear. Guard 337.

On 30 Nov 2026 the newest GitHub *reviewed* advisory was still GHSA-rj59-9f77-mvg5 (published 22:54:30 UTC 25 Nov):
about 4.5 days with none, while the unreviewed feed took hundreds and repository advisories such as
modelcontextprotocol/servers GHSA-6663-fm5v-gqm5 were served on the repository's page and never on the global API. A
scan that read the reviewed feed alone would have said "0 findings, ok" all week.

Each day the claim-watch workflow runs `scan`, which writes advisory-watch/<day>.jsonl (canonical JSON lines):

  feed_freshness    the newest reviewed advisory (id, published time), its age in hours, and whether it is stale
                    (more than 72 h old, or no advisory at all: an empty feed is never fresh)
  escalation        when stale: a note saying so, and then the scan also reads
  unreviewed_feed   the unreviewed advisories published since the newest reviewed one (count; capped at 1,000)
  repo_advisories   one line per watched repository (scripts/watched-repos.json, plus outside/seed.json): its
                    published repository advisories, from /repos/<repo>/security-advisories
  status            ok only when the reviewed feed was read and is fresh; escalated when stale; stop when anything
                    could not be read

and `check` is guard 337 on that file: it fails when there is no feed_freshness line, when on Monday to Friday (UTC, at
the time it was checked) the newest reviewed advisory is more than 72 h old and the file has no escalation note, when an
escalation did not read the unreviewed feed or a watched repository, or when the file reads as an all-clear ("ok", or
"0 findings, ok") on an empty or stale reviewed feed.

    python3 scripts/advisory_watch.py --self-test
    python3 scripts/advisory_watch.py repos                      # the watched repositories, resolved
    python3 scripts/advisory_watch.py scan --out FILE [--now ISO]
    python3 scripts/advisory_watch.py check FILE

GH_TOKEN, when set, is sent to the GitHub API only (its rate limit); every advisory read is public. Each request is
made once: nothing is retried, and a certificate that does not verify is a read that failed (row 135).
Exit 0: all hold. 1: guard 337 fails. 2: something could not be read (never a pass).
"""
import datetime as dt
import json
import os
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import security_hygiene as sh  # noqa: E402  (its fetch: one read-only GitHub GET)

API = "https://api.github.com"
WATCHED = os.path.join(HERE, "watched-repos.json")
LIMIT_H = 72
UNREVIEWED_PAGES = 10
REPO_PER_PAGE = 20
ALL_CLEAR = "0 findings, ok"
UTC = dt.timezone.utc


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    return dt.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(UTC)


def watched(path=WATCHED, root=ROOT):
    """The watched repositories: the list's own, then each `alsoFrom` file's entries, deduplicated, in order."""
    with open(path) as f:
        spec = json.load(f)
    out = list(spec.get("repos") or [])
    for rel in spec.get("alsoFrom") or []:
        with open(os.path.join(root, rel)) as f:
            out += [e["repo"] for e in json.load(f).get("entries") or [] if isinstance(e, dict) and e.get("repo")]
    seen, repos = set(), []
    for r in out:
        if r.lower() not in seen:
            seen.add(r.lower())
            repos.append(r)
    if not repos:
        raise ValueError(f"{path}: no watched repository (an empty list is never a clean watch)")
    return repos


def get_json(get, url, token):
    status, _, body = get(url, token)
    try:
        return status, json.loads(body) if status == 200 else None
    except ValueError:
        return status, None


def newest_reviewed(get, token):
    """(advisory dict or None, unread reason or None)."""
    status, items = get_json(get, f"{API}/advisories?type=reviewed&sort=published&direction=desc&per_page=5", token)
    if not isinstance(items, list):
        return None, f"reviewed feed (HTTP {status})"
    dated = [a for a in items if isinstance(a, dict) and a.get("ghsa_id") and a.get("published_at")]
    if not dated:
        return None, None
    a = max(dated, key=lambda x: parse_time(x["published_at"]))
    return {"ghsa": a["ghsa_id"], "published": iso(parse_time(a["published_at"]))}, None


def unreviewed_since(get, token, since):
    q = urllib.parse.quote(f">={iso(since)}")
    count, newest = 0, []
    for page in range(1, UNREVIEWED_PAGES + 1):
        status, items = get_json(get, f"{API}/advisories?type=unreviewed&published={q}&sort=published&direction=desc"
                                      f"&per_page=100&page={page}", token)
        if not isinstance(items, list):
            return {"line": "unreviewed_feed", "read": False, "since": iso(since), "why": f"HTTP {status}"}
        count += len(items)
        newest += [a.get("ghsa_id") for a in items if isinstance(a, dict)][:20 - len(newest)]
        if len(items) < 100:
            return {"line": "unreviewed_feed", "read": True, "since": iso(since), "count": count, "capped": False,
                    "newest": newest}
    return {"line": "unreviewed_feed", "read": True, "since": iso(since), "count": count, "capped": True, "newest": newest}


def repo_advisories(get, token, repo):
    status, items = get_json(get, f"{API}/repos/{repo}/security-advisories?state=published&sort=published&direction=desc"
                                  f"&per_page={REPO_PER_PAGE}", token)
    if not isinstance(items, list):
        return {"line": "repo_advisories", "repo": repo, "read": False, "why": f"HTTP {status}"}
    rows = [{"ghsa": a.get("ghsa_id"), "published": a.get("published_at"), "severity": a.get("severity"),
             "url": a.get("html_url")} for a in items if isinstance(a, dict)]
    return {"line": "repo_advisories", "repo": repo, "read": True, "count": len(rows), "capped": len(rows) >= REPO_PER_PAGE,
            "advisories": rows}


def scan(now_at, repos, get=None, token=None):
    """The day's lines. Never an all-clear on an empty or stale reviewed feed."""
    get = get or sh.fetch
    newest, why = newest_reviewed(get, token)
    age = round((now_at - parse_time(newest["published"])).total_seconds() / 3600, 1) if newest else None
    stale = newest is None or age > LIMIT_H
    rows = [{"line": "feed_freshness", "day": now_at.strftime("%Y-%m-%d"), "checkedAt": iso(now_at),
             "feed": "github-reviewed", "read": why is None, "newestReviewed": newest, "ageHours": age,
             "limitHours": LIMIT_H, "weekday": now_at.weekday() < 5, "stale": stale}]
    unread = [why] if why else []
    if stale and not why:
        since = parse_time(newest["published"]) if newest else now_at - dt.timedelta(hours=LIMIT_H)
        what = (f"the newest reviewed advisory, {newest['ghsa']}, was published {age} h ago (more than {LIMIT_H} h)"
                if newest else "the reviewed feed answered with no advisory at all")
        rows.append({"line": "escalation", "note": f"Escalation: {what}. The reviewed feed is not an all-clear: the "
                                                   f"unreviewed feed since {iso(since)} and {len(repos)} watched "
                                                   f"repositories' own advisories were read too."})
        rows.append(unreviewed_since(get, token, since))
        rows += [repo_advisories(get, token, r) for r in repos]
        unread += [f"{r.get('repo', 'unreviewed feed')} ({r['why']})" for r in rows[2:] if not r.get("read")]
    status = "stop" if unread or newest is None else "escalated" if stale else "ok"
    rows.append({"line": "status", "status": status, "unread": unread})
    return rows


def dump(rows):
    return "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows)


def read_day(path):
    rows = []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            if line.strip():
                row = json.loads(line)
                if not isinstance(row, dict) or not row.get("line"):
                    raise ValueError(f"{path}:{n} is not a line object")
                rows.append(row)
    return rows


def check(rows, repos):
    """Guard 337 on one day's lines: (problems, unread)."""
    problems, unread = [], []
    fresh = [r for r in rows if r.get("line") == "feed_freshness"]
    if len(fresh) != 1:
        return [f"{len(fresh)} feed_freshness lines (want 1): the day's file does not say how old the reviewed feed is"], []
    f = fresh[0]
    if not f.get("read"):
        unread.append("the reviewed feed could not be read")
    newest = f.get("newestReviewed")
    checked_at = parse_time(f["checkedAt"])
    if newest:
        age_h = (checked_at - parse_time(newest["published"])).total_seconds() / 3600
        stale = age_h > LIMIT_H
    else:
        age_h, stale = None, True
        if f.get("read"):
            problems.append("the reviewed feed answered with no advisory: an empty feed is not an all-clear")
    escalation = [r for r in rows if r.get("line") == "escalation" and str(r.get("note", "")).lower().startswith("escalation:")]
    if stale and checked_at.weekday() < 5 and not escalation:
        problems.append(f"the newest reviewed advisory is {'absent' if age_h is None else f'{age_h:.0f} h old'} on a "
                        f"weekday ({checked_at.strftime('%a')}) and the day's file has no escalation note")
    if escalation:
        unrev = [r for r in rows if r.get("line") == "unreviewed_feed"]
        if not unrev:
            problems.append("the escalation did not read the unreviewed feed")
        unread += [f"unreviewed feed ({r.get('why')})" for r in unrev if not r.get("read")]
        seen = {str(r.get("repo")).lower(): r for r in rows if r.get("line") == "repo_advisories"}
        problems += [f"the escalation did not read {r}'s advisories" for r in repos if r.lower() not in seen]
        unread += [f"{r['repo']} advisories ({r.get('why')})" for r in seen.values() if not r.get("read")]
    status = [r.get("status") for r in rows if r.get("line") == "status"]
    if stale and ("ok" in status or any(ALL_CLEAR in json.dumps(r).lower() for r in rows)):
        problems.append("an empty or stale reviewed feed is reported as an all-clear")
    if "stop" in status and not unread and newest is not None:
        unread.append("the scan says it stopped")
    return problems, unread


def self_test():
    mon = dt.datetime(2026, 11, 30, 11, 0, tzinfo=UTC)
    sat = dt.datetime(2026, 11, 28, 23, 0, tzinfo=UTC)
    old = {"ghsa": "GHSA-rj59-9f77-mvg5", "published": "2026-11-25T22:54:30Z"}

    def day(at, newest, extra=(), status="ok"):
        return [{"line": "feed_freshness", "checkedAt": iso(at), "read": True, "newestReviewed": newest}, *extra,
                {"line": "status", "status": status}]
    esc = [{"line": "escalation", "note": "Escalation: stale"}, {"line": "unreviewed_feed", "read": True, "count": 476},
           {"line": "repo_advisories", "repo": "o/r", "read": True, "count": 0}]
    cases = [
        ("a 4.5-day drought on a Monday, no note", bool(check(day(mon, old), ["o/r"])[0]), True),
        ("the same, escalated", check(day(mon, old, esc, "escalated"), ["o/r"]), ([], [])),
        ("a drought on a Saturday needs no note", check(day(sat, {**old, "published": "2026-11-25T12:00:00Z"}, (), "escalated"), ["o/r"]), ([], [])),
        ("an empty feed is never ok", bool(check(day(mon, None), ["o/r"])[0]), True),
        ("an all-clear on a stale feed fails", bool(check(day(mon, old, esc + [{"line": "note", "text": "0 findings, ok"}], "escalated"), ["o/r"])[0]), True),
        ("an escalation that skipped a watched repo fails", bool(check(day(mon, old, esc, "escalated"), ["o/r", "o/s"])[0]), True),
        ("a fresh feed is ok", check(day(mon, {**old, "published": "2026-11-30T09:00:00Z"}), ["o/r"]), ([], [])),
    ]
    bad = [f"{name}: got {got!r}, want {want!r}" for name, got, want in cases if got != want]
    for line in bad:
        print("FAIL:", line)
    print(f"advisory watch self-test: {len(cases) - len(bad)} of {len(cases)} passed")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["repos"]:
        print("\n".join(watched()))
        return 0
    if argv[:1] == ["scan"]:
        out, now_at = None, dt.datetime.now(UTC)
        it = iter(argv[1:])
        for a in it:
            if a == "--out":
                out = next(it, None)
            elif a == "--now":
                now_at = parse_time(next(it, ""))
            else:
                print(__doc__)
                return 2
        rows = scan(now_at, watched(), token=os.environ.get("GH_TOKEN"))
        text = dump(rows)
        if out:
            os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
            with open(out, "w") as f:
                f.write(text)
        sys.stdout.write(text)
        st = rows[-1]
        f = rows[0]
        print(f"guard 337 scan: reviewed feed newest {(f['newestReviewed'] or {}).get('ghsa', 'none')}, "
              f"{f['ageHours']} h old; status {st['status']}" + (f"; unread: {', '.join(st['unread'])}" if st["unread"] else ""),
              file=sys.stderr)
        return 2 if st["status"] == "stop" else 0
    if len(argv) == 2 and argv[0] == "check":
        try:
            rows = read_day(argv[1])
        except (OSError, ValueError) as error:
            print(f"STOP empty_security_setting: {argv[1]}: could not be read ({error})", file=sys.stderr)
            return 2
        problems, unread = check(rows, watched())
        for p in problems:
            print(f"guard 337: {p}", file=sys.stderr)
        for u in unread:
            print(f"STOP empty_security_setting: {u}: could not be read", file=sys.stderr)
        print(f"guard 337 check {argv[1]}: {len(problems)} problems, {len(unread)} unread", file=sys.stderr)
        return 2 if unread else 1 if problems else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
