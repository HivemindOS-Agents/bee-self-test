#!/usr/bin/env python3
"""B-05r1 (16 Nov 2026 checklist B-05, "Honest health"; leftover B-05r1, merged into B-05r2 on 1 Dec): a health log line
never reads "ok" while that agent's LESSONS.md has 3 or more step failures in the 24 hours before it.

The host writes both files: each agent's line in bee-scouts health/log/<YYYY-MM-DD>.jsonl (`agent`, `status`, `at`)
and its LESSONS.md "## Failures" list, one line a failure, newest first:

    - Failed: <step> · Reason: <why> · 2026-12-01 13:44 UTC · ... · Went to: repair

A failure that went to `policy_skip` or `stopped_on_rule` is a rule that held, not a failed step, and is not counted.
Keyless and read-only.

    python3 scripts/health_lessons.py                 # the last two days of health log lines, every agent in them
    python3 scripts/health_lessons.py 2026-12-01      # one day's log
    python3 scripts/health_lessons.py --self-test     # the fixtures only, no network

Exit 0: no such line. 1: at least one "ok" line beside 3 or more failures (each printed). 2: a log or a LESSONS.md
could not be read (never a pass).
"""
import datetime
import json
import re
import sys
import urllib.error
import urllib.request

LOG = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-scouts/main/health/log/{day}.jsonl"
LESSONS = "https://raw.githubusercontent.com/HivemindOS-Agents/hivepunk-{n}/main/LESSONS.md"
WINDOW = datetime.timedelta(hours=24)
LEAST = 3
HELD = ("policy_skip", "stopped_on_rule")
LINE = re.compile(r"^- Failed: .*? · (\d{4}-\d\d-\d\d \d\d:\d\d) UTC\b.*$", re.M)
WENT = re.compile(r"· Went to: ([a-z_]+)\s*$")


def failures(lessons):
    """Each counted failure's time (UTC), from LESSONS.md's Failures section only."""
    section = re.split(r"^## ", lessons or "", flags=re.M)
    body = next((part for part in section if part.startswith("Failures")), "")
    out = []
    for m in LINE.finditer(body):
        went = WENT.search(m.group(0))
        if went and went.group(1) in HELD:
            continue
        out.append(datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc))
    return out


def at_of(record):
    at = record.get("at")
    if isinstance(at, (int, float)):
        return datetime.datetime.fromtimestamp(at / 1000, tz=datetime.timezone.utc)
    if isinstance(at, str):
        try:
            return datetime.datetime.fromisoformat(at.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def check(records, lessons_of):
    """(problems, unread). `records`: health log lines; `lessons_of(agent)`: its LESSONS.md text, or None if unread."""
    problems, unread, cache = [], [], {}
    for record in records:
        if record.get("status") != "ok":
            continue
        agent, at = str(record.get("agent") or ""), at_of(record)
        if not agent or at is None:
            unread.append(f"a health log line with no agent or time: {json.dumps(record)[:120]}")
            continue
        if agent not in cache:
            cache[agent] = lessons_of(agent)
        text = cache[agent]
        if text is None:
            unread.append(f"#{agent}: LESSONS.md could not be read")
            continue
        n = sum(1 for t in failures(text) if at - WINDOW < t <= at)
        if n >= LEAST:
            problems.append(f"#{agent}: health reads ok at {at.isoformat()} with {n} step failures in LESSONS.md in the 24 hours before it")
    return problems, unread


def fetch(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"user-agent": "bee-self-test"}), timeout=30) as answer:
            return answer.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return "" if error.code == 404 else None
    except Exception:
        return None


def self_test():
    lessons = "\n".join([
        "# Lessons", "", "## Failures", "",
        "- Failed: Publish a small open dataset · Reason: x · 2026-12-01 13:44 UTC · 3rd time running · Went to: repair",
        "- Failed: Pay an outside service · Reason: none fits · 2026-12-01 10:34 UTC · Went to: policy_skip",
        "- Failed: Publish a small open dataset · Reason: x · 2026-12-01 07:41 UTC · Went to: repair",
        "- Failed: Build a tool · Reason: y · 2026-12-01 01:34 UTC · Went to: host_cause",
        "- Failed: Build a tool · Reason: y · 2026-11-29 01:34 UTC · Went to: repair",
        "", "## Gotchas (what sites did)", "",
        "- Failed: not a failure line of this section · 2026-12-01 12:00 UTC · Went to: repair", "",
    ])
    assert [t.strftime("%H:%M") for t in failures(lessons)] == ["13:44", "07:41", "01:34", "01:34"], failures(lessons)
    ok = {"agent": "547", "status": "ok", "at": "2026-12-01T14:00:00.000Z"}
    # Three counted failures in the 24 h before an ok line: a finding. The policy skip and the 29 Nov line do not count.
    problems, unread = check([ok], lambda a: lessons)
    assert len(problems) == 1 and "3 step failures" in problems[0] and not unread, (problems, unread)
    # The same line saying repairing is honest.
    assert check([{**ok, "status": "repairing"}], lambda a: lessons) == ([], [])
    # Two failures in the window are under the line: 07:41 and 13:44 only, read at 14:00 with 01:34 left out by time.
    late = {**ok, "at": datetime.datetime(2026, 12, 2, 2, 0, tzinfo=datetime.timezone.utc).timestamp() * 1000}
    assert check([late], lambda a: lessons) == ([], []), check([late], lambda a: lessons)
    # A failure exactly 24 h before is outside; one at the line's own minute is inside.
    edge = "## Failures\n\n" + "\n".join(f"- Failed: s · Reason: r · {t} UTC · Went to: repair" for t in ["2026-11-30 14:00", "2026-12-01 14:00", "2026-12-01 09:00"])
    assert check([ok], lambda a: edge) == ([], []), "two inside, one on the edge outside"
    # An unread LESSONS.md is never a pass.
    problems, unread = check([ok], lambda a: None)
    assert not problems and unread == ["#547: LESSONS.md could not be read"]
    print("health_lessons: 6 fixtures pass")
    return 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    today = datetime.datetime.now(datetime.timezone.utc).date()
    days = argv or [str(today - datetime.timedelta(days=1)), str(today)]
    records, unread = [], []
    for day in days:
        text = fetch(LOG.format(day=day))
        if text is None:
            unread.append(f"health/log/{day}.jsonl could not be read")
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                unread.append(f"health/log/{day}.jsonl has a line that is not JSON")
    problems, missing = check(records, lambda n: fetch(LESSONS.format(n=n)) if re.fullmatch(r"\d+", n) else None)
    unread += missing
    for line in problems:
        print(f"FAIL {line}")
    for line in unread:
        print(f"UNREAD {line}")
    print(f"health_lessons: {len(records)} log lines read, {sum(1 for r in records if r.get('status') == 'ok')} ok, {len(problems)} beside 3+ failures")
    return 2 if unread else 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
