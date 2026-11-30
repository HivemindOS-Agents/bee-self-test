#!/usr/bin/env python3
"""Guard 347 (30 Nov 2026 update, section 84.4, "competitor-monitor stays quiet"): an agent's skill notes stay quiet.

From 10 to 12 Nov the agents committed "Its notes on using <skill>" to their skills/<slug>/SKILL.md files up to four
times a day each (547's aeon-paper-pick, 4 on 12 Nov; 1071's competitor-monitor, 2 on 10 Nov), then stopped. Nothing
guards it. Read from each repository's git history; nothing in it is run. Keyless and read-only.

  repeat       more than 2 commits in one UTC day to the same skills/<slug>/SKILL.md, or to a notes file beside it
               (skills/<slug>/NOTES.md, notes.md, notes/*), is a finding: the day's 3rd and later commits are listed
  learned      a commit that adds a "Learned" line to a skill file is a finding unless that commit adds the skill's
               folder (its SKILL.md is new) or changes the file's upstream pin: a line naming a sha, sha256, commit,
               version or upstream, or holding a 40- or 64-character hex digest
  check 5      with --monitor, bee-scouts' MONITOR.md check 5 reads "a repeated failure leads to a code check or skill
               change" (the update's wording); "A failure leads to a skill." alone is a finding

    python3 scripts/skill_notes.py --self-test
    python3 scripts/skill_notes.py [--since 2026-11-10] [--judge-days N] [--monitor MONITOR.md] DIR...
                                   # DIR: clones of hivepunk-<n> with history (blobless is fine)

Every finding since --since is reported; with --judge-days N only those of the last N days decide the exit (a notes
commit of 12 Nov can never be undone). An absent skills/ folder has no notes and is said as default_used; a clone
whose history cannot be read, or a --monitor file that is empty, STOPs. Exit 0: nothing; 1: a finding; 2: a STOP.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import git_history  # noqa: E402
import security_input as si  # noqa: E402

SINCE = "2026-11-10"
LIMIT = 2
SKILL_FILE = re.compile(r"^skills/([^/]+)/(?:SKILL\.md|NOTES\.md|notes\.md|notes/.+)$")
LEARNED = re.compile(r"^\+(?!\+\+).*\bLearned\b", re.M)
PIN = re.compile(r"\b(?:sha(?:256)?|commit|version|upstream)\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b", re.I)
CHECK_5 = re.compile(r"a repeated failure leads to a code check or skill change", re.I)


def utc(since):
    """A --since date is midnight UTC, never the machine's own zone."""
    return f"{since}T00:00:00Z" if re.fullmatch(r"\d{4}-\d\d-\d\d", since or "") else since


def notes_commits(repo, since=SINCE):
    """[{h, at, subject, files: [(status, path)]}] for commits since `since` that touch a skill or notes file."""
    return [c for c in git_history.commits(repo, utc(since), ["skills/"]) if any(SKILL_FILE.match(p) for _, p in c["files"])]


def repeats(commits):
    """[{file, day, commits: [h], extra: [h]}] where one file got more than LIMIT commits in one UTC day."""
    days = {}
    for c in commits:
        for _, path in c["files"]:
            if SKILL_FILE.match(path):
                days.setdefault((path, c["at"].strftime("%Y-%m-%d")), []).append(c)
    out = []
    for (path, day), rows in sorted(days.items()):
        if len(rows) > LIMIT:
            rows = sorted(rows, key=lambda c: c["at"])
            out.append({"file": path, "day": day, "commits": [c["h"][:8] for c in rows], "extra": [c["h"][:8] for c in rows[LIMIT:]],
                        "at": rows[-1]["at"].strftime("%Y-%m-%dT%H:%M:%SZ"), "subject": rows[-1]["subject"][:90]})
    return out


def file_diffs(repo, h):
    """{path: unified diff text} of one commit's skill files, with no context lines."""
    out = git_history.git(repo, "show", "--format=", "--no-renames", "-U0", h, "--", "skills/")
    diffs, path = {}, None
    for line in out.splitlines():
        if line.startswith("diff --git "):
            path = line.split(" b/", 1)[-1]
            diffs[path] = ""
        elif path is not None:
            diffs[path] += line + "\n"
    return diffs


def learned_problems(repo, commits, diffs_of=None):
    """[{h, file, at}] for a commit that adds a Learned line to a skill file with no new folder and no pin change."""
    diffs_of = diffs_of or (lambda h: file_diffs(repo, h))
    out = []
    for c in commits:
        status = {p: s for s, p in c["files"]}
        for path, diff in diffs_of(c["h"]).items():
            m = SKILL_FILE.match(path)
            if not m or not LEARNED.search(diff):
                continue
            new_folder = status.get(f"skills/{m.group(1)}/SKILL.md") == "A"
            changed = [l for l in diff.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---")) and not re.search(r"\bLearned\b", l)]
            if new_folder or any(PIN.search(l) for l in changed):
                continue
            out.append({"h": c["h"][:8], "file": path, "at": c["at"].strftime("%Y-%m-%dT%H:%M:%SZ"), "subject": c["subject"][:90]})
    return out


def monitor_problems(text):
    """bee-scouts MONITOR.md: its check 5 says a repeated failure leads to a code check or skill change."""
    m = re.search(r"^5\. \*\*(.+?)\*\*(.*?)(?=^\d+\. \*\*|^## |\Z)", text, re.M | re.S)
    if not m:
        return ["MONITOR.md has no check 5"]
    if not CHECK_5.search(m.group(1) + m.group(2)):
        return [f"MONITOR.md check 5 reads \"{m.group(1).strip()}\", not \"a repeated failure leads to a code check or skill change\""]
    return []


def check(repo, since=SINCE):
    name = os.path.basename(os.path.normpath(repo))
    report = {"repo": name, "notesCommits": 0, "repeats": [], "learned": [], "unread": []}
    commits = notes_commits(repo, since)
    if not commits and not git_history.git(repo, "ls-tree", "-d", "HEAD", "skills").strip():
        report["unread"].append(si.default_used(f"{name} skills/", "absent: it has no skill folder, so no notes"))
    report["notesCommits"] = len(commits)
    report["repeats"] = repeats(commits)
    git_history.prefetch(repo, utc(since), ["skills/"])
    report["learned"] = learned_problems(repo, commits)
    return report


# ---------------------------------------------------------------------------------------------------------------- fixtures
def build(root, name, commits):
    """A git repository from [(iso time, message, {path: text})]."""
    repo = os.path.join(root, name)
    os.makedirs(repo)
    git_history.git(repo, "init", "--quiet")
    for at, message, files in commits:
        for path, text in files.items():
            full = os.path.join(repo, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "a") as f:
                f.write(text)
        git_history.git(repo, "add", "-A")
        git_history.git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet", "-m", message,
                        env={"GIT_AUTHOR_DATE": at, "GIT_COMMITTER_DATE": at})
    return repo


def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    root = tempfile.mkdtemp(prefix="skill-notes-")
    head = "---\nname: \"x\"\ndescription: \"x\"\nsource_sha256: \"" + "a" * 64 + "\"\n---\n"
    note = lambda day, title: f"\n## {day}: {title}\n\nWhy: its notes say a tool counts only when its folder runs green.\n"
    try:
        # 547's aeon-paper-pick on 12 Nov 2026: four notes commits in one UTC day (00:17, 00:33, 01:42, 02:45).
        f = "skills/aeon-paper-pick/SKILL.md"
        repo = build(root, "hivepunk-547", [("2026-11-11T09:00:00Z", "Its pinned copy of aeon-paper-pick", {f: head})] +
                     [(f"2026-11-12T{t}:00Z", "Its notes on using aeon-paper-pick", {f: note("2026-11-12", f"pick {i}")}) for i, t in enumerate(["00:17", "00:33", "01:42", "02:45"])])
        got = check(repo, "2026-11-10")
        want("547 aeon-paper-pick, 4 notes commits on 12 Nov: a repeat, its 3rd and 4th listed", [(r["file"], r["day"], len(r["extra"])) for r in got["repeats"]] == [(f, "2026-11-12", 2)], got["repeats"])
        # Three a day fails; two pass (1071's competitor-monitor on 10 Nov: 15:04 and 16:11).
        g = "skills/competitor-monitor/SKILL.md"
        two = build(root, "hivepunk-1071", [("2026-11-09T09:00:00Z", "Its pinned copy of competitor-monitor", {g: head}),
                                            ("2026-11-10T15:04:21Z", "Its notes on using competitor-monitor", {g: note("2026-11-10", "glb-structure-check")}),
                                            ("2026-11-10T16:11:57Z", "Its notes on using competitor-monitor", {g: note("2026-11-10", "self-test paths")})])
        got = check(two, "2026-11-10")
        want("2 notes commits a day to one skill file pass", (got["repeats"], got["learned"], got["notesCommits"]) == ([], [], 2), got)
        three = build(root, "hivepunk-1071-three", [("2026-11-09T09:00:00Z", "pin", {g: head})] +
                      [(f"2026-11-10T1{h}:00:00Z", "Its notes on using competitor-monitor", {g: note("2026-11-10", str(h))}) for h in range(3)])
        got = check(three, "2026-11-10")
        want("3 notes commits a day to one skill file fail", [len(r["commits"]) for r in got["repeats"]] == [3], got["repeats"])
        split = build(root, "hivepunk-split", [("2026-11-09T09:00:00Z", "pin", {g: head})] +
                      [(t, "Its notes", {g: note("d", t)}) for t in ("2026-11-10T22:00:00Z", "2026-11-10T23:30:00Z", "2026-11-11T00:30:00Z")])
        want("three commits across a UTC midnight are two days", check(split, "2026-11-10")["repeats"] == [])
        # "Learned" only on a new skill folder or an upstream pin change.
        learned = build(root, "hivepunk-learned", [
            ("2026-11-09T09:00:00Z", "pin", {g: head}),
            ("2026-11-10T03:17:12Z", "Its notes on using competitor-monitor", {g: "\nLearned: The self-test only went green once samples lived on disk.\n"}),
            ("2026-11-11T03:00:00Z", "Its pinned copy of competitor-monitor: version and checks", {g: "\nversion: 2 (upstream sha256 " + "b" * 64 + ")\nLearned: v2 checks its paths.\n"}),
            ("2026-11-12T03:00:00Z", "A new skill", {"skills/new-skill/SKILL.md": head + "\nLearned: first use.\n"})])
        got = check(learned, "2026-11-10")
        want("a Learned line with no new folder and no pin change is a finding; with either it is not", [(x["file"], x["at"][:10]) for x in got["learned"]] == [(g, "2026-11-10")], got["learned"])
        # MONITOR.md check 5.
        old = "## Checks\n\n5. **A failure leads to a skill.**\n   Pass: when two of its steps in a day fail, a card line follows.\n\n6. **Asking other agents is worth it.**\n"
        new = old.replace("A failure leads to a skill.", "A repeated failure leads to a code check or skill change.")
        want("MONITOR.md check 5 as it reads on 30 Nov is a finding", len(monitor_problems(old)) == 1, monitor_problems(old))
        want("MONITOR.md check 5 in the update's wording passes", monitor_problems(new) == [], monitor_problems(new))
        want("no check 5 is a finding", monitor_problems("## Checks\n\n1. **x**\n") == ["MONITOR.md has no check 5"])
        empty = os.path.join(root, "hivepunk-empty")
        build(root, "hivepunk-empty", [("2026-11-10T00:00:00Z", "start", {"README.md": "x\n"})])
        got = check(empty, "2026-11-10")
        want("no skills/ folder: nothing, said as default_used", (got["notesCommits"], len(got["unread"])) == (0, 1), got)
    finally:
        import shutil
        shutil.rmtree(root, ignore_errors=True)
    for line in bad:
        print("FAIL", line)
    print(f"skill notes self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    since, days, monitor, repos, it = SINCE, None, None, [], iter(argv)
    for a in it:
        if a == "--since":
            since = next(it, None)
        elif a == "--judge-days":
            days = int(next(it, "0"))
        elif a == "--monitor":
            monitor = next(it, None)
        else:
            repos.append(a)
    if not repos and not monitor:
        print(__doc__)
        return 2
    reports, stops, problems = [], 0, []
    if monitor:
        try:
            problems = monitor_problems(si.read_text(monitor, "MONITOR.md"))
        except si.Stop as stop:
            si.stop_line(stop)
            stops += 1
    for repo in repos:
        try:
            reports.append(check(repo, since))
        except (OSError, subprocess.SubprocessError) as error:
            stops += 1
            si.stop_line(si.Stop(si.EMPTY, repo, f"its history could not be read: {error}"))
    print(json.dumps({"since": since, "judgeDays": days, "monitor": problems, "repos": reports}, indent=2, default=str))
    judged = 0
    for r in reports:
        for x in r["repeats"]:
            print(f"{r['repo']}: repeat: {x['file']} had {len(x['commits'])} notes commits on {x['day']} ({', '.join(x['commits'])})", file=sys.stderr)
        for x in r["learned"]:
            print(f"{r['repo']}: learned: {x['h']} added a Learned line to {x['file']} with no new folder and no pin change ({x['at']})", file=sys.stderr)
        judged += len(git_history.judged(r["repeats"], days)[0]) + len(git_history.judged(r["learned"], days)[0])
    for p in problems:
        print(f"bee-scouts: {p}", file=sys.stderr)
    total = sum(len(r["repeats"]) + len(r["learned"]) for r in reports)
    print(f"skill notes: {sum(r['notesCommits'] for r in reports)} notes commits since {since}, {total} findings ({judged} judged"
          f"{'' if days is None else f' in the last {days} days'}), {len(problems)} MONITOR.md finding(s), in {len(reports)} repositories", file=sys.stderr)
    return 2 if stops else 1 if judged or problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
