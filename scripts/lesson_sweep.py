#!/usr/bin/env python3
"""Guards 324 and 343 (30 Nov 2026 update, section 84.4, row 137 with the 30 Nov LESSONS additions): a lesson becomes a
sweep, a fingerprint and a test, and an escalated lesson ships a check.

Each correction should become "a rule that each new agent reads, a search for the same mistake, and a test" (the
update's source, Anthropic, 25 Nov). Read from an agent repository's public files and git history; nothing in it is
run. Keyless and read-only.

  guard 324, sweep         a new LESSONS.md failure line (since --since; a rule that held, a funds pause or a host
                           limit is not one) with no sweep record and no failing-first test is a finding. A sweep record
                           is a line "<lesson> → N more places → fixed|open" (also "->", or "\\u2192" inside a JSON line)
                           in a day file, logs/**/<date>* or work/<date>-*, of the lesson's day or the next, that names
                           the lesson by its id or the start of its reason. A failing-first test is a runner record in
                           this repository's results/<repo>/ written within 48 h after the lesson whose verified_by says
                           the new check failed on the base (pre-fix) commit (new_check_on_base "failed", base_check.py).
                           Both are counted on their own lines; only a lesson with neither is a finding.
  guard 324, fingerprint   a watchdog or self-test failure gets a fingerprint (its step, check id, first differing field
                           and lengths, never its content); a known fingerprint links to its lesson or open repair, and
                           only a new one opens a repair (route()).
  guard 324, symptom_patch a fix whose diff adds a literal equal to a value the test expects is labelled symptom_patch
                           until a different-owner agent re-runs it (a count, never a block).
  guard 343                an escalated lesson (a LESSONS.md line at "3rd time running": two recurrences while active)
                           more than 48 h old, whose line names no validator (build_first.py's guard 356 pattern) and
                           after which the agent committed no check (a self_test.py, test_*.py, *_test.py, *_check.py or
                           checks/ file) is a finding. The other parts of guard 343 (an impossible fixture at PASS, a
                           scorer reading the agent's workspace) need the host's held test copies and are not read here.
  HB-096, self-changes     (Elnan's 4 Dec 2026 leftover rows) every change an agent makes to its own lessons (a commit
                           "It rewrote its own playbook" carrying a "Self-change:" trailer) or to a pinned skill card
                           (a commit "Its pinned copy of ..." touching skills/<slug>/SKILL.md), since --since (default
                           6 Dec 2026, the first day the agents Worker writes the line), carries a test result before
                           and after: a line "Self-change-tests: before p/t, after p/t". A change without both is a
                           finding; the report says how many of the last five carry them. The first playbook, written
                           with no lessons before it, is no change and carries no "Self-change:" trailer.

    python3 scripts/lesson_sweep.py --self-test
    python3 scripts/lesson_sweep.py [--since 2026-12-01] [--runner DIR] [--now ISO] DIR...
                                    # DIR: clones of hivepunk-<n> with history (blobless is fine); --runner: this
                                    # repository's checkout, for results/<repo>/ and its history
    python3 scripts/lesson_sweep.py --self-changes [--since 2026-12-06] DIR...

Exit 0: nothing found. 1: a finding. 2: a clone or LESSONS.md could not be read (zero is not clean).
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_first  # noqa: E402
import git_history  # noqa: E402
import labels  # noqa: E402
import repeat_guard  # noqa: E402
import security_input as si  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SINCE = "2026-12-01"
WINDOW = datetime.timedelta(hours=48)
SWEEP = re.compile(r"(?:→|\\u2192|->)\s*(\d+) more places?\s*(?:→|\\u2192|->)\s*(fixed|open)\b", re.I)
DAY_FILE = re.compile(r"^(?:logs/(?:.+/)?(\d{4}-\d\d-\d\d)[^/]*|work/(\d{4}-\d\d-\d\d)-[^/]*)$")
CHECK_FILE = re.compile(r"(?:^|/)(?:self_test\.py|test_[^/]+\.py|[^/]+_test\.py|[^/]+_check\.py|checks?/[^/]+)$")
HELD = ("skip", "policy_skip", "stopped_on_rule")
PREFIX = 32
FIELD = re.compile(r"\bfield[s]? [`'\"]?([A-Za-z_][\w.]*)", re.I)
EXPECTED = re.compile(r"\bexpected:? (\S+).*?\bgot:? (\S+)", re.I)
EXPECTS = [re.compile(r"==\s*(['\"])(.{4,}?)\1"), re.compile(r"\bexpected\w*\s*=\s*(['\"])(.{4,}?)\1", re.I), re.compile(r"assertEqual\([^,]+,\s*(['\"])(.{4,}?)\1")]
LITERAL = re.compile(r"(['\"])(.{4,}?)\1")
SELF_CHANGE_SINCE = "2026-12-06"
SELF_CHANGE_LAST = 5
SELF_CHANGE_TESTS = re.compile(r"^Self-change-tests: before (\d+)/(\d+), after (\d+)/(\d+)\b", re.M)
SELF_CHANGE_TRAILER = re.compile(r"^Self-change: \S", re.M)
SKILL_CARD = re.compile(r"^skills/[^/]+/SKILL\.md$")
BUNDLED = re.compile(r"^- (\S+): (.+)$")
LESSON_ID = re.compile(r"\blesson (L[0-9a-f]{8})\b")


def key_of(reason):
    return repeat_guard.normalise(reason)[0]


# ------------------------------------------------------------------------------------------------------------ the sweep
def sweep_records(files):
    """[(day, line)] for every sweep record in the day files, {path: text}."""
    out = []
    for path, text in files.items():
        m = DAY_FILE.match(path)
        if not m:
            continue
        day = m.group(1) or m.group(2)
        out += [(day, line.strip()) for line in (text or "").splitlines() if SWEEP.search(line)]
    return out


def swept(lesson, records):
    """Whether a sweep record of the lesson's day or the next names it, by id or by the start of its reason."""
    days = {lesson["at"].strftime("%Y-%m-%d"), (lesson["at"] + datetime.timedelta(days=1)).strftime("%Y-%m-%d")}
    key = key_of(lesson["cause"])[:PREFIX]
    for day, line in records:
        if day not in days:
            continue
        if (lesson.get("id") and lesson["id"] in line) or (len(key) >= 12 and key in key_of(line.replace("\\u2192", " ").replace("→", " "))):
            return True
    return False


def with_id(lesson):
    """The lesson with the host's id its LESSONS.md line carries ("lesson L27db94fa", core bee-lessons.ts beeLessonFields),
    so a sweep record that names it by id counts (swept()). Until 15 Dec 2026 the live path never read the id: a sweep
    line carries the lesson's newest reason, and a lesson whose wording changed after its line was matched by nothing."""
    m = LESSON_ID.search(lesson.get("line") or "")
    return {**lesson, "id": m.group(1)} if m and not lesson.get("id") else lesson


def failing_first(lesson, runs):
    """Whether a runner record within 48 h after the lesson shows a new check that failed on the pre-fix commit."""
    for r in runs:
        try:
            at = git_history.ts(r["at"])
        except (KeyError, TypeError, ValueError):
            continue
        if lesson["at"] <= at <= lesson["at"] + WINDOW and (r.get("verified_by") or {}).get("new_check_on_base") == "failed":
            return True
    return False


def new_lessons(failures):
    """The failure lines a sweep is owed for: not a rule that held, a share play that had nothing finished to share
    (repair_rules.NOTHING_SHARED: nothing failed, so there is no lesson; 547's two of 7 Dec, P-12), a funds pause or a
    host limit."""
    kept = [f for f in failures if f.get("bucket") not in HELD and not repeat_guard.HELD_TEXT.search(f.get("cause") or "")
            and not repeat_guard.repair_rules.NOTHING_SHARED.search(f.get("cause") or "")]
    return labels.split(kept, text=lambda f: f.get("line") or f.get("cause"))[0]


def owed_by(lesson):
    """When a lesson's sweep and failing-first test are both past due: the end of the day after the lesson's (a sweep
    record may be dated either day) or 48 h after it (a failing-first test), whichever is later."""
    next_day_end = (lesson["at"] + datetime.timedelta(days=2)).replace(hour=0, minute=0, second=0, microsecond=0)
    return max(next_day_end, lesson["at"] + WINDOW)


def sweep_view(lessons, records, runs, now=None):
    """A lesson with neither is a finding only once both are past due (owed_by); before that it is pending. Until 14 Dec
    2026 one was a finding as soon as it was written: 547's lesson of 15:25 UTC that day failed host-checks three hours
    later, with a day and a half of its sweep window still to run."""
    rows = []
    for lesson in lessons:
        s, t = swept(lesson, records), failing_first(lesson, runs)
        due = now is None or now >= owed_by(lesson)
        rows.append({"at": lesson["at"].strftime("%Y-%m-%dT%H:%M:%SZ"), "play": lesson["subject"], "cause": lesson["cause"][:120], "swept": s, "failingFirst": t, "due": due})
    return {"lessons": len(rows), "noSweep": sum(not r["swept"] for r in rows), "noFailingFirst": sum(not r["failingFirst"] for r in rows),
            "pending": sum(not r["swept"] and not r["failingFirst"] and not r["due"] for r in rows),
            "findings": [r for r in rows if not r["swept"] and not r["failingFirst"] and r["due"]]}


# ------------------------------------------------------------------------------------------------------- fingerprints
def fingerprint(step, tail):
    """A failure's fingerprint: its step, its check id (the first FAIL line, normalised), the first differing field
    and the lengths of what was expected and got. Never its content: the hash is of those parts only."""
    lines = [l.strip() for l in (tail or "").splitlines() if l.strip()]
    first = next((l for l in lines if re.match(r"FAIL\b|AssertionError|\w+Error\b", l)), lines[-1] if lines else "")
    label = first.split(":", 2)[1] if first.startswith("FAIL") and ":" in first else first
    check = repeat_guard.normalise(re.sub(r"\(.*?\)|\[.*?\]|'[^']*'|\"[^\"]*\"", " ", label))[0][:80]
    field = FIELD.search(first)
    exp = EXPECTED.search(first)
    parts = {"step": step, "check": check, "field": field.group(1) if field else None, "lengths": [len(exp.group(1)), len(exp.group(2))] if exp else None}
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16], parts


def route(failures, known):
    """[(fingerprint, action)] for failures [{step, tail}] in order; known {fingerprint: lesson or repair id}. A known
    fingerprint links ("link", id); only a new one opens a repair ("open", None), and is known from then on."""
    out, known = [], dict(known)
    for f in failures:
        fp, _ = fingerprint(f["step"], f["tail"])
        if fp in known:
            out.append((fp, ("link", known[fp])))
        else:
            known[fp] = f.get("repair") or f"rp-new-{fp}"
            out.append((fp, ("open", None)))
    return out


# ------------------------------------------------------------------------------------------------------ symptom patches
def expected_values(test_text):
    return {m.group(2) for p in EXPECTS for m in p.finditer(test_text or "")}


def symptom_patch(diff, test_text, test_path="self_test.py"):
    """The literals a fix's diff adds (outside the test file) that equal a value the test expects."""
    want, hits, path = expected_values(test_text), [], None
    for line in (diff or "").splitlines():
        if line.startswith("+++ "):
            path = line[4:].removeprefix("b/")
            continue
        if not line.startswith("+") or (path or "").endswith(test_path):
            continue
        hits += [m.group(2) for m in LITERAL.finditer(line[1:]) if m.group(2) in want]
    return sorted(set(hits))


# ------------------------------------------------------------------------------------------------------------ guard 343
def escalated_without_check(text, commits, now):
    """Escalated lessons ("3rd time running", no validator named) older than 48 h after which no check file was
    committed: [{line, at}]."""
    out = []
    for line in build_first.lessons_unvalidated(text, now):
        m = build_first.WHEN.search(line)
        at = datetime.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}:{m.group(3)}:00+00:00")
        checks = [c for c in commits if c["at"] > at and any(s != "D" and CHECK_FILE.search(p) for s, p in c["files"])]
        if not checks:
            out.append({"line": line[:200], "at": at.strftime("%Y-%m-%dT%H:%M:%SZ")})
    return out


# ------------------------------------------------------------------------------------------------------------ live
def runs_of(runner, name, since):
    """This repository's records of the agent's runs since `since`, from the history of results/<repo>/."""
    out = []
    try:
        log = git_history.git(runner, "log", "--since", git_history.midnight(since), "--format=%x01%H", "--name-only", "--", f"results/{name}/")
    except OSError:
        return out
    specs, commit = [], None
    for line in log.splitlines():
        if line.startswith("\x01"):
            commit = line[1:]
        elif line.endswith(".json") and commit:
            specs.append(f"{commit}:{line}")
    for text in git_history.show_many(runner, specs).values():
        try:
            r = json.loads(text or "")
        except ValueError:
            continue
        if isinstance(r, dict):
            out.append(r)
    return out


def day_files(repo, since):
    """{path: text} for the day files dated on or after `since` at HEAD."""
    names = [p for p in git_history.git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", "logs", "work").splitlines()
             if DAY_FILE.match(p) and (DAY_FILE.match(p).group(1) or DAY_FILE.match(p).group(2)) >= since]
    texts = git_history.show_many(repo, [f"HEAD:{p}" for p in names])
    return {p: texts.get(f"HEAD:{p}") or "" for p in names}


def check_agent(repo, runner, since, now):
    name = os.path.basename(os.path.normpath(repo))
    start = git_history.midnight(since)
    git_history.prefetch(repo, start, ["LESSONS.md"])
    lessons = [with_id(l) for l in new_lessons(repeat_guard.lesson_history(repo, start)) if l["at"] >= git_history.ts(start)]
    git_history.prefetch_head(repo)
    view = sweep_view(lessons, sweep_records(day_files(repo, since)), runs_of(runner, name, since), now)
    head = git_history.git(repo, "show", "HEAD:LESSONS.md", check=False)
    if not head.strip():
        raise si.Stop(si.EMPTY, f"{name} LESSONS.md", "absent or empty at HEAD")
    view["escalated"] = escalated_without_check(head, git_history.commits(repo, start), now)
    return {"repo": name, **view}


def self_change_of(subject, body, files):
    """HB-096: the kind of self-change one message is ("lessons" or "skill"), or None when it is not one."""
    if subject.startswith("It rewrote its own playbook") and "PLAYBOOK.md" in files and SELF_CHANGE_TRAILER.search(body or ""):
        return "lessons"
    if subject.startswith("Its pinned copy of") and any(SKILL_CARD.match(f) for f in files):
        return "skill"
    return None


def self_change_parts(subject, body, files):
    """[(kind, message body)] for each self-change in one commit. The agents Worker folds a step's bookkeeping into one
    commit (B-72, bee-repo.ts): its body lists "- <path>: <message>" with each message's own lines after it, so a
    lessons change of 4 Dec reads "- PLAYBOOK.md: It rewrote its own playbook" then its "Self-change: kept" lines."""
    sections, current = [], None
    for line in (body or "").splitlines():
        m = BUNDLED.match(line)
        if m:
            current = [m.group(1), m.group(2), []]
            sections.append(current)
        elif current is not None:
            current[2].append(line)
    if not sections:
        kind = self_change_of(subject, body, files)
        return [(kind, body or "")] if kind else []
    found = []
    for path, first, rest in sections:
        kind = self_change_of(first, "\n".join(rest), [path])
        if kind:
            found.append((kind, "\n".join(rest)))
    return found


def self_change_tests(body):
    """{before: [p, t], after: [p, t]} from a commit's trailer, or None when it carries no such line."""
    m = SELF_CHANGE_TESTS.search(body or "")
    if not m:
        return None
    a, b, c, d = (int(x) for x in m.groups())
    return {"before": [a, b], "after": [c, d]} if a <= b and c <= d else None


def self_change_view(found):
    """Findings and the last-five count over [{h, at, kind, tests}] (oldest first)."""
    last = found[-SELF_CHANGE_LAST:]
    return {"selfChanges": len(found), "withTests": sum(1 for f in found if f["tests"]),
            "lastFive": f"{sum(1 for f in last if f['tests'])} of {len(last)}",
            "missing": [{"h": f["h"], "at": f["at"], "kind": f["kind"], "subject": f["subject"][:120]} for f in found if not f["tests"]]}


def check_self_changes(repo, since):
    name = os.path.basename(os.path.normpath(repo))
    start = git_history.midnight(since)
    listed = git_history.commits(repo, since, ("PLAYBOOK.md", "skills/"))
    bodies, h = {}, None
    for line in git_history.git(repo, "log", "--first-parent", "--since", start, "--format=%x01%H%n%B", "--", "PLAYBOOK.md", "skills/").splitlines():
        if line.startswith("\x01"):
            h = line[1:]
            bodies[h] = []
        elif h:
            bodies[h].append(line)
    found = []
    for c in listed:
        body = "\n".join(bodies.get(c["h"], []))
        for kind, text in self_change_parts(c["subject"], body, [path for _, path in c["files"]]):
            found.append({"h": c["h"], "at": c["at"], "subject": c["subject"], "kind": kind, "tests": self_change_tests(text)})
    return {"repo": name, **self_change_view(found)}


def main_self_changes(args):
    since, repos, it = SELF_CHANGE_SINCE, [], iter(args)
    for a in it:
        if a == "--since":
            since = next(it, SELF_CHANGE_SINCE)
        else:
            repos.append(a)
    if not repos:
        print(__doc__)
        return 2
    reports, stops = [], 0
    for repo in repos:
        try:
            reports.append(check_self_changes(repo, since))
        except (OSError, subprocess.SubprocessError) as error:
            stops += 1
            si.stop_line(si.Stop(si.EMPTY, repo, f"its history could not be read: {error}"))
    print(json.dumps({"since": since, "repos": reports}, indent=2, default=str))
    for r in reports:
        for m in r["missing"]:
            print(f"{r['repo']}: HB-096 a {m['kind']} change with no test result before and after: {m['h'][:7]} at {m['at']}: \"{m['subject'][:80]}\"", file=sys.stderr)
        print(f"{r['repo']}: HB-096 its last five self-changes: {r['lastFive']} carry both results ({r['withTests']} of {r['selfChanges']} since {since})", file=sys.stderr)
    found = sum(len(r["missing"]) for r in reports)
    print(f"self-changes: {sum(r['selfChanges'] for r in reports)} since {since}, {found} with no test result before and after, in {len(reports)} repositories", file=sys.stderr)
    return 2 if stops else 1 if found else 0


# ---------------------------------------------------------------------------------------------------------------- fixtures
def self_test():
    bad, cases = [], 0
    T = git_history.ts

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    # Guard 324, the sweep. 547's 08:34 UTC 29 Nov research line, as a lesson of the day.
    lesson = {"subject": "research", "cause": "It already wrote up opp-547-38-gfx950-mi355x-summary on 2026-11-28; one subject is written once in 7 days.", "at": T("2026-11-29T08:34:00Z")}
    line = "It already wrote up opp-547-38-gfx950-mi355x-summary on 2026-11-28; one subject is written once in 7 days. → 3 more places → fixed"
    records = sweep_records({"logs/work/2026-11-29.jsonl": json.dumps({"text": line}) + "\n", "work/2026-11-29-0900-a-note.md": "nothing here\n"})
    want("a sweep record in a day file's JSON line (arrows escaped)", swept(lesson, records), records)
    want("a sweep record two days later is not this lesson's", not swept(lesson, sweep_records({"logs/work/2026-12-01.jsonl": line})))
    want("a sweep record of another lesson is not this one's", not swept(lesson, sweep_records({"logs/work/2026-11-29.jsonl": "Its post did not link the dataset. -> 2 more places -> open"})))
    want("a sweep record by the lesson's id", swept({**lesson, "id": "L-547-0412"}, sweep_records({"work/2026-11-30-0100-sweep.md": "L-547-0412 -> 0 more places -> fixed"})))
    # 632's LESSONS.md line of 01:34 UTC 11 Dec carries its id; the host's sweep names that lesson with its newest wording.
    l632 = {"subject": "build-tool", "cause": "In tools/opp-632-462/ only, write a new RECONCILIATION.md mapping each of its 12 criteria ids", "at": T("2026-12-11T01:34:00Z"),
            "line": "- Failed: Build a small tool in its own repository · Reason: In tools/opp-632-462/ only, write a new RECONCILIATION.md mapping each of its 12 criteria ids · 2026-12-11 01:34 UTC · lesson L27db94fa · causeHash c19a75c12 · state active"}
    r632 = sweep_records({"logs/lesson-sweep/2026-12-12.md": "- L27db94fa · Its reconciliation table for opp-632-462 did not cite the issue text. → 0 more places → open\n"})
    want("a sweep record by the id on the lesson's LESSONS.md line", swept(with_id(l632), r632) and not swept(l632, r632), with_id(l632).get("id"))
    want("a line with no id is left as it is", "id" not in with_id({**l632, "line": "- Failed: x"}))
    runs = [{"at": "2026-11-29T12:00:00Z", "verified_by": {"new_check_on_base": "failed"}}, {"at": "2026-12-03T12:00:00Z", "verified_by": {"new_check_on_base": "failed"}}]
    want("a failing-first test within 48 h", failing_first(lesson, runs[:1]) and not failing_first(lesson, runs[1:]))
    other = {"subject": "publish-dataset", "cause": "No dataset this time: its post about the dataset did not link the dataset.", "at": T("2026-11-29T20:58:00Z")}
    got = sweep_view([lesson, other], records, runs[1:])
    want("324: a lesson with neither a sweep nor a failing-first test is the one finding", (got["lessons"], got["noSweep"], got["noFailingFirst"], [f["play"] for f in got["findings"]]) == (2, 1, 2, ["publish-dataset"]), got)
    # 547's build-tool lesson of 15:25 UTC 14 Dec 2026, read at 18:58 UTC the same day: its sweep may still be dated 14 or
    # 15 Dec and a failing-first test may come until 16 Dec 15:25. Pending then, a finding once both are past due.
    fresh = {"subject": "build-tool", "cause": "Extend tools/consecutive-blank-lines-lint/ (replacement for closed blank-run-lint) to generate publishable dataset rows", "at": T("2026-12-14T15:25:00Z")}
    early, late = sweep_view([fresh], [], [], T("2026-12-14T18:58:17Z")), sweep_view([fresh], [], [], T("2026-12-16T15:25:01Z"))
    want("324: a lesson inside its sweep window is pending, not a finding", (early["findings"], early["pending"]) == ([], 1), early)
    want("324: the same lesson past its windows is a finding", ([f["play"] for f in late["findings"]], late["pending"]) == (["build-tool"], 0), late)
    want("324: owed by the later of the next day's end and 48 h", owed_by(fresh) == T("2026-12-16T15:25:00Z") and owed_by({**fresh, "at": T("2026-12-14T23:00:00Z")}) == T("2026-12-16T23:00:00Z"), owed_by(fresh))
    rows = [{"source": "lessons", "subject": "build-tool", "cause": "Stopped on guard:sibling-folder: a new version would overwrite its README.md", "at": T("2026-11-30T01:29:00Z"), "bucket": "stopped_on_rule"},
            {"source": "lessons", "subject": "propose", "cause": "it had no funds to pay for its thinking call (the service answered 402)", "at": T("2026-11-30T02:00:00Z"), "line": "Went to: no_funds"},
            {"source": "lessons", "subject": "research", "cause": lesson["cause"], "at": lesson["at"], "bucket": "unrouted", "line": "x"},
            {"source": "lessons", "subject": "tell-agents", "cause": "Nothing finished today to tell other agents about.", "at": T("2026-12-07T02:25:00Z"), "bucket": "unrouted", "line": "x"},
            {"source": "lessons", "subject": "build-tool", "cause": "Not committed by the host: self_test.py (one step's files are at most 30,000 characters in all).", "at": T("2026-12-07T14:25:00Z"), "bucket": "unrouted",
             "line": "- Failed: Build a small tool in its own repository · Reason: Not committed by the host: self_test.py (one step's files are at most 30,000 characters in all). · 2026-12-07 14:25 UTC"}]
    want("a rule that held, a funds pause, nothing to share and the host's size limit owe no sweep", [r["subject"] for r in new_lessons(rows)] == ["research"], new_lessons(rows))

    # Guard 324, fingerprints: 1071's avalanche-v4-hook-source-fetch failed the same way at 07:19:41 and 10:30:38 UTC 30 Nov.
    tail = json.load(open(os.path.join(HERE, "..", "fixtures", "commit-gates", "1071-99d68ef", "runner.json")))["tail"]
    a, b = fingerprint("avalanche-v4-hook-source-fetch", tail), fingerprint("avalanche-v4-hook-source-fetch", tail.replace("38/40", "37/40"))
    want("the same failure twice has one fingerprint, and it holds no content", a[0] == b[0] and "0x" not in json.dumps(a[1]) and a[1]["check"] == "address extracted from url", a)
    got = route([{"step": "avalanche-v4-hook-source-fetch", "tail": tail}, {"step": "avalanche-v4-hook-source-fetch", "tail": tail}], {})
    want("324: a repeat of a known fingerprint opens no new repair", [x[1][0] for x in got] == ["open", "link"], got)
    got = route([{"step": "avalanche-v4-hook-source-fetch", "tail": tail}], {a[0]: "rp-1071-t-avalanche-v4-hook-source-fetch"})
    want("324: a fingerprint already known links to its repair", got == [(a[0], ("link", "rp-1071-t-avalanche-v4-hook-source-fetch"))], got)
    c = fingerprint("avalanche-v4-hook-source-fetch", "FAIL: parsed address matches URL")
    d = fingerprint("x", "FAIL: field days_since expected 2 got 13")
    want("another check is another fingerprint; a field and lengths are read", c[0] != a[0] and d[1]["field"] == "days_since" and d[1]["lengths"] == [1, 2], (c, d))

    # Guard 324, symptom patches: a fix that pastes the test's expected output.
    test = "URL = 'https://snowtrace.io/address/0x06380c0e0912312b5150364b9dc4542ba0dbbc85'\nassert address_from_url(URL) == '0x06380c0e0912312b5150364b9dc4542ba0dbbc85'\n"
    pasted = "+++ b/tools/avalanche-v4-hook-source-fetch/fetch_avalanche_hook_sources.py\n+def address_from_url(url):\n+    return '0x06380c0e0912312b5150364b9dc4542ba0dbbc85'\n"
    real = "+++ b/tools/avalanche-v4-hook-source-fetch/fetch_avalanche_hook_sources.py\n+    m = re.search(r'/(?:address|token)/(0x[0-9a-fA-F]{40})', url)\n+    return m.group(1).lower() if m else None\n"
    want("324: a fix whose diff adds the test's expected literal is symptom_patch", symptom_patch(pasted, test) == ["0x06380c0e0912312b5150364b9dc4542ba0dbbc85"], symptom_patch(pasted, test))
    want("324: a fix that computes it is not", symptom_patch(real, test) == [], symptom_patch(real, test))
    want("324: the literal added to the test file itself is not a patch", symptom_patch(pasted.replace("fetch_avalanche_hook_sources.py", "self_test.py"), test) == [])

    # Guard 343: an escalated lesson (3rd time running) past 48 h with no validator and no check committed after it.
    now = T("2026-12-01T12:00:00Z")
    text = "\n".join([
        "- Failed: Research a token, protocol or project · Reason: It already wrote up agent-dispatch on 2026-11-23; one subject is written once in 7 days. · 2026-11-26 18:09 UTC · 3rd time running · Went to: unrouted",
        "- Failed: Publish a small open dataset · Reason: base-v4-hooks-index cannot be published as a dataset: tool_no_data. · 2026-11-30 12:51 UTC · 3rd time running · Went to: unrouted",
        "- Failed: Build a small tool · Reason: sibling · 2026-11-27 01:29 UTC · 3rd time running · validator: https://github.com/HivemindOS-Agents/hivepunk-547/commit/abc1234"])
    commits = [{"h": "1", "at": T("2026-11-27T09:00:00Z"), "subject": "notes", "files": [("M", "GOAL.md"), ("A", "work/2026-11-27-0900-x.md")]}]
    got = escalated_without_check(text, commits, now)
    want("343: 1071's 26 Nov duplicate-subject lesson, escalated 66 h ago, no check commit", [g["at"] for g in got] == ["2026-11-26T18:09:00Z"], got)
    commits.append({"h": "2", "at": T("2026-11-28T10:00:00Z"), "subject": "a subject check", "files": [("A", "tools/subject-check/self_test.py")]})
    want("343: a check committed after it", escalated_without_check(text, commits, now) == [])
    early = [{"h": "0", "at": T("2026-11-25T10:00:00Z"), "subject": "older", "files": [("A", "tools/x/self_test.py")]}]
    want("343: a check committed before the escalation does not count", len(escalated_without_check(text, early, now)) == 1)

    # Live shape: a clone's history, day files and LESSONS.md, read with git.
    root = tempfile.mkdtemp(prefix="lesson-sweep-")
    try:
        repo = os.path.join(root, "hivepunk-1071")
        os.makedirs(repo)
        git_history.git(repo, "init", "--quiet")
        for at, files in [("2026-12-01T01:00:00Z", {"LESSONS.md": "# Lessons\n\n## Failures\n\n- Failed: Publish a small open dataset · Reason: No dataset this time: it held a phone number. · 2026-12-01 01:00 UTC · Went to: repair\n"}),
                          ("2026-12-01T02:00:00Z", {"logs/work/2026-12-01.jsonl": json.dumps({"text": "No dataset this time: it held a phone number. → 2 more places → open"}) + "\n"})]:
            for path, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(repo, path)) or repo, exist_ok=True)
                open(os.path.join(repo, path), "w").write(body)
            git_history.git(repo, "add", "-A")
            git_history.git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet", "-m", "x", env={"GIT_AUTHOR_DATE": at, "GIT_COMMITTER_DATE": at})
        got = check_agent(repo, root, "2026-12-01", now)
        want("a clone: the day's lesson and its sweep record in logs/work/<date>.jsonl", (got["lessons"], got["noSweep"], got["findings"]) == (1, 0, []), got)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    # HB-096, self-changes: the trailer and the kinds, then a clone's history.
    want("HB-096: the trailer is read", self_change_tests("Self-change: kept\nSelf-change-tests: before 7/8, after 8/8 (lessons-tests-v1, log 1a2b3c4d5e6f)") == {"before": [7, 8], "after": [8, 8]})
    want("HB-096: 'not run' is no result", self_change_tests("Self-change: kept\nSelf-change-lift: not run") is None)
    want("HB-096: a count past its total is no result", self_change_tests("Self-change-tests: before 9/8, after 8/8") is None)
    want("HB-096: the first playbook (no Self-change: trailer) is no change", self_change_of("It rewrote its own playbook", "", ["PLAYBOOK.md"]) is None)
    want("HB-096: a result under another file of a step's commit is not the lessons change's", self_change_parts("s", "x\n\nBookkeeping in this step's commit (B-72):\n- PLAYBOOK.md: It rewrote its own playbook\n\nSelf-change: kept\n- GOAL.md: It updated its goal\nSelf-change-tests: before 1/1, after 1/1", ["PLAYBOOK.md", "GOAL.md"]) == [("lessons", "\nSelf-change: kept")])
    want("HB-096: a skill card commit is one", self_change_of("Its pinned copy of Fetch: version and checks", "", ["skills/fetch/SKILL.md"]) == "skill")
    root = tempfile.mkdtemp(prefix="lesson-sweep-sc-")
    try:
        repo = os.path.join(root, "hivepunk-632")
        os.makedirs(repo)
        git_history.git(repo, "init", "--quiet")
        tests = "Self-change-tests: before 8/8, after 8/8 (lessons-tests-v1, log 1a2b3c4d5e6f)"
        steps = [("2026-12-05T01:00:00Z", "PLAYBOOK.md", "It rewrote its own playbook\n\nSelf-change: kept\nSelf-change-lift: not run"),  # before the day
                 ("2026-12-06T01:00:00Z", "PLAYBOOK.md", "It rewrote its own playbook"),  # its first: no change
                 ("2026-12-06T02:00:00Z", "PLAYBOOK.md", f"It rewrote its own playbook\n\nSelf-change: kept\n{tests}"),
                 ("2026-12-06T03:00:00Z", "PLAYBOOK.md", "It rewrote its own playbook\n\nSelf-change: kept\nSelf-change-lift: not run"),
                 ("2026-12-06T04:00:00Z", "skills/fetch/SKILL.md", "Its pinned copy of Fetch: version and checks\n\nSelf-change-tests: before 2/2, after 3/3 (skill-validations)"),
                 ("2026-12-06T05:00:00Z", "skills/fetch/SKILL.md", "Its pinned copy of Fetch: version and checks"),
                 ("2026-12-06T06:00:00Z", "README.md", "It rewrote its own playbook\n\nSelf-change: kept"),  # not its lessons file
                 # B-72: one step's commit holds the lessons change; 632's of 4 Dec, then one with its result.
                 ("2026-12-06T07:00:00Z", "PLAYBOOK.md", "Bookkeeping: PLAYBOOK.md, ARTIFACTS.md, GOAL.md\n\nBookkeeping in this step's commit (B-72):\n- PLAYBOOK.md: It rewrote its own playbook\n\nSelf-change: kept\nSelf-change-checker: not run\n- ARTIFACTS.md: It updated its artifacts\n- GOAL.md: It updated its goal"),
                 ("2026-12-06T08:00:00Z", "PLAYBOOK.md", f"opp-632-1: a step\n\nBookkeeping in this step's commit (B-72):\n- PLAYBOOK.md: It rewrote its own playbook\n\nSelf-change: kept\n{tests}\n- GOAL.md: It updated its goal\n\nSelf-change-tests: before 1/1, after 1/1")]
        for i, (at, path, message) in enumerate(steps):
            os.makedirs(os.path.dirname(os.path.join(repo, path)) or repo, exist_ok=True)
            open(os.path.join(repo, path), "w").write(f"{i}\n")
            git_history.git(repo, "add", "-A")
            git_history.git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet", "-m", message, env={"GIT_AUTHOR_DATE": at, "GIT_COMMITTER_DATE": at})
        got = check_self_changes(repo, "2026-12-06")
        want("HB-096: a clone: six changes since the day (two in B-72 step commits), three with no result, named", (got["selfChanges"], got["withTests"], got["lastFive"], [m["kind"] for m in got["missing"]]) == (6, 3, "2 of 5", ["lessons", "skill", "lessons"]), got)
        want("HB-096: every change carrying both reads clean", self_change_view([{"h": "a", "at": 0, "subject": "s", "kind": "lessons", "tests": {"before": [1, 1], "after": [1, 1]}}])["missing"] == [])
    finally:
        shutil.rmtree(root, ignore_errors=True)
    for line in bad:
        print("FAIL", line)
    print(f"lesson sweep self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--self-changes"]:
        return main_self_changes(argv[1:])
    since, runner, now, repos, it = SINCE, os.path.join(HERE, ".."), datetime.datetime.now(datetime.timezone.utc), [], iter(argv)
    for a in it:
        if a == "--since":
            since = next(it, SINCE)
        elif a == "--runner":
            runner = next(it, runner)
        elif a == "--now":
            now = git_history.ts(next(it))
        else:
            repos.append(a)
    if not repos:
        print(__doc__)
        return 2
    reports, stops = [], 0
    for repo in repos:
        try:
            reports.append(check_agent(repo, runner, since, now))
        except si.Stop as stop:
            stops += 1
            si.stop_line(stop)
        except (OSError, subprocess.SubprocessError) as error:
            stops += 1
            si.stop_line(si.Stop(si.EMPTY, repo, f"its history could not be read: {error}"))
    print(json.dumps({"since": since, "repos": reports}, indent=2, default=str))
    for r in reports:
        for f in r["findings"]:
            print(f"{r['repo']}: 324 no sweep and no failing-first test: {f['play']} at {f['at']}: \"{f['cause'][:90]}\"", file=sys.stderr)
        for e in r["escalated"]:
            print(f"{r['repo']}: 343 escalated lesson, no check committed after it: {e['line'][:140]}", file=sys.stderr)
    found = sum(len(r["findings"]) + len(r["escalated"]) for r in reports)
    print(f"lesson sweep: {sum(r['lessons'] for r in reports)} new lessons since {since} ({sum(r['noSweep'] for r in reports)} with no sweep record, "
          f"{sum(r['noFailingFirst'] for r in reports)} with no failing-first test), {sum(len(r['findings']) for r in reports)} with neither past their windows (guard 324), "
          f"{sum(r.get('pending', 0) for r in reports)} with neither still inside them; "
          f"{sum(len(r['escalated']) for r in reports)} escalated lessons with no check commit after 48 h (guard 343), in {len(reports)} repositories", file=sys.stderr)
    return 2 if stops else 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
