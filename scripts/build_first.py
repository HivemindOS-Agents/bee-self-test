#!/usr/bin/env python3
"""Build first, the host-checks half (30 Nov 2026 dev update, section 84.2; rows 153 and 156; guards 353 and 356).

Guard 353 (row 153): no agent PLAYBOOK.md or LESSONS.md line bans hosting or deploying a site, an app, a page or a
service, or names datasets as the only proven play. 1071's PLAYBOOK.md said "Do not research, plan or build any way to
host or deploy a website" (copied from the host's own website line, since lifted) and "Dataset is the only externally
proven play"; with those lines every app step is refused by the agent's own playbook. The host drops such lines from
every rewrite and every kept playbook (hivemind-os/src/shared/hive/core/bee-own-playbook.ts beeOwnBuildFirstRefusal;
its test is tests/build-first.test.ts). This file is the second copy, read on the agents' public files: keep the three
patterns the same.

Guard 356 (row 156), second half: a LESSONS.md line at "3rd time running" that is more than 48 h old names a validator,
the commit that turned the lesson into a check ("validator: <commit link or sha>"), or it is reported.

    python3 scripts/build_first.py --self-test
    python3 scripts/build_first.py --trees DIR...                  # guard 353, checkouts of hivepunk-<n>
    python3 scripts/build_first.py --lessons DIR... [--now ISO]    # guard 356's 48-hour rule

Exit 0: none found. 1: found. 2: a file named could not be read, or nothing was named (zero is not clean). It blocks the
host's merge, never an agent: a repair, never a rest.
"""
import datetime
import json
import os
import re
import sys

BANS = [
    r"\b(?:do not|don't|never|no|avoid|stop)\b[^.;]{0,60}\b(?:host(?:ing)?|deploy(?:ing|ment)?)\b[^.;]{0,40}\b(?:website|site|app|page|service)s?\b",
    r"\bdatasets? (?:is|are) (?:the|our|its) only\b[^.;]{0,30}\bproven\b",
    r"\bonly (?:externally )?proven play\b[^.;]{0,30}\bdatasets?\b|\bdatasets?\b[^.;]{0,30}\bonly (?:externally )?proven play\b",
]
BAN = [re.compile(p, re.I) for p in BANS]
FILES = ("PLAYBOOK.md", "LESSONS.md")
THIRD = re.compile(r"\b(?:3rd|third|[4-9]th|\d{2,}th) time running\b", re.I)
WHEN = re.compile(r"\b(\d{4}-\d{2}-\d{2}) (\d{2}):(\d{2}) UTC\b")
VALIDATOR = re.compile(r"\bvalidator: (?:https://github\.com/\S+/commit/[0-9a-f]{7,40}|[0-9a-f]{7,40})\b", re.I)


def lint(text):
    """Each line that bans hosting or deploying, or names datasets as the only proven play."""
    return [line.strip() for line in (text or "").replace("\r", "").split("\n") if line.strip() and any(p.search(line) for p in BAN)]


def lessons_unvalidated(text, now):
    """Each "3rd time running" line older than 48 h that names no validator commit. The line's own time is the last
    "YYYY-MM-DD HH:MM UTC" before its "time running" field: a Reason can quote an older time of its own (HC-1, 11 Dec
    2026: 632's lesson of 10 Dec 04:04 UTC quotes "its split record 2026-12-08 01:48 UTC", and was read as 64 h old at
    the runs of 17:23 and 23:33 UTC that day, 13 and 19 h after it was written)."""
    out = []
    for line in (text or "").replace("\r", "").split("\n"):
        third = THIRD.search(line)
        if not third or VALIDATOR.search(line):
            continue
        stamps = list(WHEN.finditer(line[:third.start()])) or list(WHEN.finditer(line))
        if not stamps:
            continue
        m = stamps[-1]
        at = datetime.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}:{m.group(3)}:00+00:00")
        if now - at > datetime.timedelta(hours=48):
            out.append(line.strip())
    return out


def read_trees(roots, names):
    files, unread = [], []
    for root in roots:
        if not os.path.isdir(root):
            unread.append(f"{root}: not a checkout")
            continue
        files += [os.path.join(root, n) for n in names if os.path.isfile(os.path.join(root, n))]
    return files, unread


def check(files, fn):
    problems, unread = [], []
    for path in files:
        try:
            with open(path, encoding="utf-8") as f:
                found = fn(f.read())
        except OSError as error:
            unread.append(f"{path}: {error.strerror}")
            continue
        problems += [f"{path}: {s[:200]}" for s in found]
    return problems, unread


def self_test():
    now = datetime.datetime(2026, 12, 1, 12, tzinfo=datetime.timezone.utc)
    cases = [
        ("1071 PLAYBOOK.md L17 on 30 Nov", "- Do not research, plan or build any way to host or deploy a website.", 1),
        ("1071 PLAYBOOK.md L7 on 30 Nov", "- Dataset is the only externally proven play (23 settled, mean 2.9); keep publishing small open datasets.", 1),
        ("a ban on an app", "Never deploy an app of its own.", 1),
        ("datasets only, said the other way", "The only proven play is datasets on Hugging Face.", 1),
        ("a tool line", "- Finish and verify small tools in tools/ with a committed, passing self-test.", 0),
        ("547's dataset line (steered by the host's rule, not banned)", "- Publish finished, self-tested folders as Hugging Face datasets under hivepunk-547-db38b7a4.", 0),
        ("a dataset avoid line", "- Avoid dataset reproductions of easily verifiable public pages that add nothing new.", 0),
        ("the host's own rule", "Tools and apps first; a dataset ships when a tool produced it.", 0),
        ("the host's site line", "HivemindOS builds and publishes it from your ARTIFACTS.md, your posts and your pictures, so it needs no hosting work of yours.", 0),
    ]
    failed = 0
    for name, text, want in cases:
        got = len(lint(text))
        ok = (got > 0) == (want > 0)
        failed += not ok
        print(f"{'ok' if ok else 'FAIL'}: guard 353 {name} ({got} found, want {'some' if want else 'none'})")
    lessons = "\n".join([
        "- Failed: Research a token · Reason: It already wrote up opp-547-38 on 2026-11-28. · 2026-11-28 11:29 UTC · 3rd time running · source: its log · sha f1af74e9",
        "- Failed: Research a token · Reason: same · 2026-11-30 11:29 UTC · 3rd time running · source: its log",
        "- Failed: Build a tool · Reason: sibling · 2026-11-27 01:29 UTC · 3rd time running · validator: https://github.com/HivemindOS-Agents/hivemindos/commit/abc1234",
        "- Failed: Pay a service · Reason: none fits · 2026-11-26 04:04 UTC · 2nd time running",
    ])
    found = lessons_unvalidated(lessons, now)
    ok = len(found) == 1 and "2026-11-28" in found[0]
    failed += not ok
    print(f"{'ok' if ok else 'FAIL'}: guard 356 a 3rd-time lesson older than 48 h with no validator ({len(found)} found, want 1)")
    # HC-1: 632's LESSONS.md line 14 at 0a79e0c108 (10 Dec 2026), read at 23:33 UTC that day: its Reason quotes an older
    # time, and the line's own time (04:04 UTC) is the one before "3rd time running". 19 h old: not yet a finding.
    quoted = ("- Failed: Build a small tool in its own repository · Reason: Stopped on host:folder-step-cap: tools/mt-code-line-stats/ "
              "took its 4 steps (its split record 2026-12-08 01:48 UTC): a further step on it is refused, its own work or an item's. "
              "· 2026-12-10 04:04 UTC · 3rd time running · source: record-v1 its log at 2026-12-10T04:04Z · sha 361173dc")
    at_run = datetime.datetime(2026, 12, 10, 23, 33, tzinfo=datetime.timezone.utc)
    ok2 = lessons_unvalidated(quoted, at_run) == [] and len(lessons_unvalidated(quoted, at_run + datetime.timedelta(hours=29))) == 1
    failed += not ok2
    print(f"{'ok' if ok2 else 'FAIL'}: guard 356 a lesson's age is its own time, not a time its Reason quotes (none at 19 h, one at 48 h)")
    total = len(cases) + 2
    print(f"build first self-test: {total - failed} of {total} passed")
    return 1 if failed else 0


def roots_after(argv, flag):
    if flag not in argv:
        return []
    out = []
    for root in argv[argv.index(flag) + 1:]:
        if root.startswith("--"):
            break
        out.append(root)
    return out


def main(argv):
    if "--self-test" in argv:
        return self_test()
    now = datetime.datetime.now(datetime.timezone.utc)
    if "--now" in argv:
        now = datetime.datetime.fromisoformat(argv[argv.index("--now") + 1].replace("Z", "+00:00"))
    problems, unread, files = [], [], []
    if "--trees" in argv:
        f, u = read_trees(roots_after(argv, "--trees"), FILES)
        p, u2 = check(f, lint)
        files, problems, unread = files + f, problems + p, unread + u + u2
    if "--lessons" in argv:
        f, u = read_trees(roots_after(argv, "--lessons"), ("LESSONS.md",))
        p, u2 = check(f, lambda text: lessons_unvalidated(text, now))
        files, problems, unread = files + f, problems + p, unread + u + u2
    if not files:
        print("build first: nothing named to read (zero is not clean)")
        return 2
    print(json.dumps({"files": len(files), "problems": problems, "unread": unread}, indent=2))
    return 2 if unread else 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
