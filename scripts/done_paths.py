#!/usr/bin/env python3
"""HB-067 G (22 Nov 2026 update, section 5 G): a build step's work note headed **Done** needs a real change.

Rules 3 and 6 say a note may not claim a file that its commit does not hold. A work note (work/*.md in an agent's
repository) for a build step ("spent ... on Build a small tool in its own repository") is headed **Done** only when:

  done-without-tool-commit   a commit in that step changed something under tools/. An empty commit is no change, and
                             neither is the host's SELFTEST_OUTPUT.md nor a commit the host made ("HivemindOS ...")
  done-without-folder        every tools/<name> the note names is a folder at the note's commit

A step's commits are the ones after the agent's previous work note and at most STEP_MINUTES before this one.

Shadow mode, report-only: it changes nothing. Keyless and read-only; nothing in an agent repository is run.

    python3 scripts/done_paths.py --self-test                  # fixtures/done-paths/, replayed into a temp git repo
    python3 scripts/done_paths.py [--since 2026-11-14] [--judge-days N] DIR...
                                                               # clones of hivepunk-<n> with history; every problem
                                                               # since --since is reported, and with --judge-days only
                                                               # those of the last N days count for the exit

Exit 0 when every Done build note holds, 1 when one does not, 2 when a clone could not be read.
"""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import git_history  # noqa: E402

SINCE = "2026-11-14"
STEP_MINUTES = 30
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fixtures", "done-paths")
DONE = re.compile(r"^\*\*Done\*\*\s*$", re.M)
BUILD = re.compile(r"\bspent \S+ on Build a small tool\b")
NAMED = re.compile(r"(?<![A-Za-z0-9_./-])tools/([A-Za-z0-9_-][A-Za-z0-9._-]*)")
NOT_A_CHANGE = ("SELFTEST_OUTPUT.md",)


def is_done_build(text):
    return bool(DONE.search(text or "")) and bool(BUILD.search(text or ""))


# A name followed by one of these, or ending in "...", is a pattern the note names (a closed prefix: "avoiding every
# closed prefix including tools/mt-data-\u2026/", "tools/mt-data-*", "tools/mt-code-<name>/"), never a folder it claims.
# 1071's notes of 9 to 10 Dec 2026 named 18 such prefixes, each read as a missing folder (20 of the 38 problems that
# counted on 14 Dec). A real folder whose name ends in a hyphen (632's tools/attribution-docs-/) is still a folder.
PATTERN_AFTER = ("\u2026", "*", "<", "{")


def named_folders(text):
    text = text or ""
    out = set()
    for m in NAMED.finditer(text):
        raw = m.group(1)
        if raw.endswith("...") or text[m.end():m.end() + 1] in PATTERN_AFTER and text[m.end():m.end() + 1]:
            continue
        # In prose, “the listed tools/folders I can use” describes a collection. Still check
        # literal references, including the real folder tools/folders/ and its descendants.
        if (raw == "folders" and re.search(r"\b(?:listed|available|existing) +$", text[:m.start()], re.I)
                and re.match(r" +(?:I|we|you|they)\b", text[m.end():], re.I)):
            continue
        name = raw.rstrip(".")
        if "." not in name:
            out.add(name)
    return sorted(out)


def tool_change(commit):
    """The paths under tools/ a commit really changed, the host's own writes left out."""
    if commit["subject"].startswith("HivemindOS "):
        return []
    return [p for _, p in commit["files"] if p.startswith("tools/") and os.path.basename(p) not in NOT_A_CHANGE]


def check(commits, texts, folders_at):
    """commits: oldest first, {h, at, subject, files}; texts: {"<h>:<path>": note text}; folders_at(h) -> the set of
    tools/ folder names at commit h. Returns (done build notes, problems)."""
    notes, problems, previous = 0, [], None
    window = datetime.timedelta(minutes=STEP_MINUTES)
    for i, c in enumerate(commits):
        added = [p for st, p in c["files"] if st == "A" and p.startswith("work/") and p.endswith(".md")]
        for path in added:
            text = texts.get(f"{c['h']}:{path}")
            if text is not None and is_done_build(text):
                notes += 1
                step = [d for d in commits[:i + 1] if (previous is None or d["at"] > previous) and c["at"] - d["at"] <= window]
                title = text.splitlines()[0].lstrip("# ").strip()[:100] if text else ""
                where = {"note": path, "at": c["at"].strftime("%Y-%m-%dT%H:%M:%SZ"), "commit": c["h"][:12], "title": title}
                if not any(tool_change(d) for d in step):
                    problems.append({**where, "kind": "done-without-tool-commit"})
                have = folders_at(c["h"])
                for name in named_folders(text):
                    if name not in have:
                        problems.append({**where, "kind": "done-without-folder", "folder": f"tools/{name}"})
        if added:
            previous = c["at"]
    return notes, problems


def check_repo(repo, since=SINCE):
    git_history.prefetch(repo, since, ["work/"])
    commits = git_history.commits(repo, since)
    specs = [f"{c['h']}:{p}" for c in commits for st, p in c["files"] if st == "A" and p.startswith("work/") and p.endswith(".md")]
    texts = git_history.show_many(repo, specs)
    cache = {}

    def folders_at(h):
        if h not in cache:
            out = git_history.git(repo, "ls-tree", "-d", "--name-only", h, "tools/", check=False)
            cache[h] = {line.split("/", 1)[1] for line in out.splitlines() if "/" in line}
        return cache[h]
    return check(commits, {k: v for k, v in texts.items() if v is not None}, folders_at)


def summary(problems):
    out = {"done-without-tool-commit": 0, "done-without-folder": 0}
    for p in problems:
        out[p["kind"]] += 1
    out["notes"] = len({p["note"] for p in problems})
    return out


# ---------------------------------------------------------------------------------------------------------------- fixtures
def replay(history, into):
    """Write fixtures/done-paths/history.json into a new git repository: each step's files, then its commit (an
    empty one when it lists none), at its own time."""
    run = lambda *args, env=None: subprocess.run(["git", "-C", into, *args], check=True, capture_output=True, env={**os.environ, **(env or {})})
    run("init", "--quiet")
    for step in history:
        for path, text in step.get("write", {}).items():
            os.makedirs(os.path.dirname(os.path.join(into, path)), exist_ok=True)
            note = text if not text.startswith("@") else open(os.path.join(FIXTURES, text[1:]), encoding="utf-8").read()
            open(os.path.join(into, path), "w", encoding="utf-8").write(note)
            run("add", path)
        env = {"GIT_AUTHOR_DATE": step["at"], "GIT_COMMITTER_DATE": step["at"], "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
               "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        run("commit", "--quiet", "--allow-empty", "--no-gpg-sign", "-m", step["subject"], env=env)


def self_test():
    bad = []
    history = json.load(open(os.path.join(FIXTURES, "history.json"), encoding="utf-8"))
    tmp = tempfile.mkdtemp(prefix="done-paths-")
    try:
        replay(history["steps"], tmp)
        notes, problems = check_repo(tmp, "2026-11-01")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    got = sorted((p["note"].split("/")[-1], p["kind"], p.get("folder")) for p in problems)
    want = sorted((n, k, f) for n, k, f in history["want"])
    for case in history["cases"]:
        note = case["note"]
        g = sorted(x for x in got if x[0] == note)
        w = sorted(x for x in want if x[0] == note)
        if g != w:
            bad.append(f"{case['name']}: got {g}, want {w}")
    if notes != history["doneBuildNotes"]:
        bad.append(f"Done build notes: got {notes}, want {history['doneBuildNotes']}")
    # --judge-days: every problem is reported, and only those inside the window count for the exit. 632's 20 Nov notes
    # (before the host's 22 Nov fix) judged on 29 Nov with a 7-day window are history; one of 28 Nov is not.
    rows = [{"at": "2026-11-20T23:46:15Z", "note": "a"}, {"at": "2026-11-28T10:00:00Z", "note": "b"}]
    inside, before = git_history.judged(rows, 7, now=git_history.ts("2026-11-29T06:40:00Z"))
    if [r["note"] for r in inside] != ["b"] or [r["note"] for r in before] != ["a"] or git_history.judged(rows, None) != (rows, []):
        bad.append(f"the judging window: got {inside}, {before}")
    phrase = "not among the listed tools/folders I can carry on from"
    if named_folders(phrase + " in tools/gleam-version-guard/") != ["gleam-version-guard"]:
        bad.append("1071's prose was mistaken for a folder")
    for path in ["tools/folders", "tools/folders/a.py", "the listed tools/folders/", "tools/folders I changed"]:
        if named_folders(path) != ["folders"]:
            bad.append(f"missed a real folder: {path}")
    total = len(history["cases"]) + 7
    for line in bad:
        print("FAIL", line)
    print(f"done paths self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    since, days, repos, it = SINCE, None, [], iter(argv)
    for a in it:
        if a == "--since":
            since = next(it)
        elif a == "--judge-days":
            days = int(next(it))
        else:
            repos.append(a)
    if not repos:
        print(__doc__)
        return 2
    reports, unread = [], 0
    for repo in repos:
        n = re.sub(r"^hivepunk-", "", os.path.basename(os.path.normpath(repo)))
        try:
            notes, problems = check_repo(repo, since)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            unread += 1
            print(f"could not read {repo}: {error}", file=sys.stderr)
            continue
        inside, before = git_history.judged(problems, days)
        reports.append({"agent": n, "doneBuildNotes": notes, **summary(problems), "problems": problems, "judged": len(inside), "history": len(before)})
    print(json.dumps({"since": since, "judgeDays": days, "mode": "shadow", "agents": reports}, indent=2))
    for r in reports:
        print(f"hivepunk-{r['agent']}: {r['doneBuildNotes']} Done build notes, {r['notes']} fail: {r['done-without-tool-commit']} done-without-tool-commit, "
              f"{r['done-without-folder']} done-without-folder", file=sys.stderr)
    total = sum(len(r["problems"]) for r in reports)
    judged = sum(r["judged"] for r in reports)
    window = f"; {judged} in the last {days} days count, {total - judged} before them are history" if days is not None else ""
    print(f"done paths: {sum(r['notes'] for r in reports)} of {sum(r['doneBuildNotes'] for r in reports)} Done build notes fail, {total} problems, in {len(reports)} agents{window}", file=sys.stderr)
    return 2 if unread else 1 if judged else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
