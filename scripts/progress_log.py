#!/usr/bin/env python3
"""Guards 195, 196 and 197 (25 Nov 2026 dev update, section 58, row 63, HB-098): the progress files that let one tool's
work span check-ins, read from each agent repository's public history.

The host writes `progress/<tool>.md` (monorepo hivemind-os/src/shared/hive/core/agent-progress.ts agentProgressFile;
the agents service's progress.ts commits it). A header, written once (`- tool: tools/<tool>/`, `- open: yes|no`, ...),
then one line per check-in that touched the tool:

    - 2026-11-25 07:04 UTC · status: blocked · changed: none · next: ... · eta: 2 check-ins · spent: $0.16

A check-in that leaves the open tool untouched writes no line; after 4 of them (8 while the newest line's status is
`waiting-runner`) the host flags the tool, closes the file and releases its claim, and says so in that day's work
receipt (`logs/work/<day>.jsonl`, "Flagged tools/<tool>/: 4 check-ins with no change; ..."). The closing line itself
waits for the next commit of tool files.

  guard 195  missing-progress    a tools/<tool>/ folder changed in the last 24 h, more than one check-in (15 min) ago,
                                 that has no progress/<tool>.md. The host's own writes are not a change: a commit
                                 whose subject starts "HivemindOS ", and SELFTEST_OUTPUT.md (as in done_paths.py)
  guard 196  progress-only       a commit whose only change is under progress/: the line rides in the tool's own
                                 commit, or in the bookkeeping or day receipt commit beside other files, never alone
  guard 197  stalled             an open progress file (`- open: yes`) whose tool has not changed since its newest line,
                                 with no "Flagged tools/<tool>/" receipt, though the day receipts reach past the
                                 deadline (4 check-ins, 8 when that line is `waiting-runner`, twice over, after the
                                 host's 10-minute quiet window: deadline()) and show the agent went on working after
                                 it. No public file counts check-ins one by one (a quiet one writes nothing), so time
                                 with a 2x margin over the host's measured flag times stands in; an agent that stopped
                                 checking in is never judged, and the receipts are written once a day, so a file is
                                 judged only once they reach its deadline
             sibling             a new tools/<name>/ folder first committed while progress/<tool>.md was open, where
                                 <name> is a sibling of <tool> by the host's name rule (core agent-opportunity.ts
                                 agentOppFamilies: "<tool>-..." or the same first two tokens)
             unreadable          an open progress file with no line this reader can parse: the format drifted from
                                 agentProgressLineText, so the stall check above cannot be made

Every problem since --since (default START, the first progress file, 25 Nov 2026) is reported; with --judge-days N
only those of the last N days count for guard 196's exit (as rule_stops and repeat_guard: a commit made before the
host's fix can never be undone). 195 and 197 judge the repository as it stands now.

    python3 scripts/progress_log.py --self-test          # fixtures/progress-log/cases.json, each replayed into a git repo
    python3 scripts/progress_log.py [--guard 195|196|197] [--since DAY] [--judge-days N] [--now ISO] DIR...
    python3 scripts/progress_log.py [--guard ...] --org ORG --into DIR    # every hivepunk-* and agent-* repository in
                                                          # the org's own public listing (security_hygiene.read_org),
                                                          # cloned blobless into DIR (a clone already there is fetched)

Every problem of every guard is printed; the exit is decided by the --guard ones (all three when none is named):
0 none, 1 a problem, 2 a repository that could not be listed, cloned or read (a STOP, never a pass). Keyless and
read-only; nothing in an agent repository is run.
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

START = "2026-11-25"
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fixtures", "progress-log")
STATUSES = ("building", "waiting-runner", "blocked", "published", "idle", "released")
STALL, STALL_RUNNER = 4, 8
QUIET_AFTER = datetime.timedelta(minutes=10)     # the host's PROGRESS_QUIET_AFTER_MS
CHECK_IN = datetime.timedelta(minutes=15)        # the check-in period (the median gap is 15.5 to 16 min, section 58)


def deadline(limit):
    """How long after a line the host has certainly flagged a tool that stalled: `limit` check-ins, twice over, after
    its 10-minute quiet window. Measured on 30 Nov 2026 over all 39 Flagged receipts of 547, 632 and 1071 since 25 Nov:
    each came 18 min to 1 h 03 min after the tool's last change, so 2 h 10 min (4 h 10 min while waiting on the runner)
    leaves the host twice its own time."""
    return QUIET_AFTER + 2 * limit * CHECK_IN
NOT_A_CHANGE = ("SELFTEST_OUTPUT.md",)
# Files HivemindOS writes itself under tools/ that are no tool (repo_layout.json "hostFiles": the self-launch intent, 1 Dec
# 2026): a commit that changes only these changes no tool, so it needs no progress file (guard 195) and is no tool change
# (guard 197).
with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "repo_layout.json"), encoding="utf-8") as _f:
    HOST_FILES = frozenset(json.load(_f).get("hostFiles", []))
REPO_NAME = re.compile(r"^(hivepunk-\d+|agent-[A-Za-z0-9-]+)$")
LINE = re.compile(r"^- (\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC · status: (\S+) · changed: (.*?) · next: (.*?) · eta: (.*?) · spent: (.*)$")
OPEN = re.compile(r"^- open: (yes|no)\s*$", re.M)
TOOL = re.compile(r"^- tool: tools/(.+?)/\s*$", re.M)
FLAGGED = re.compile(r"^Flagged tools/(.+?)/:")
# Receipts that are not the agent's own check-in: the host's flag, the runner's results and the host's launch writes.
SKIP_RECEIPT = re.compile(r"^(Flagged tools/|Self-test of |Marked task |Wrote its launch intent)")
GUARDS = ("195", "196", "197")


def parse(text):
    """{tool, open, lines: [{at, status, changed}], bad: [line]} of one progress file."""
    tool, opened = TOOL.search(text or ""), OPEN.search(text or "")
    lines, bad = [], []
    for raw in (text or "").splitlines():
        if not raw.startswith("- ") or not re.match(r"^- \d{4}-\d{2}-\d{2} ", raw):
            continue
        m = LINE.match(raw)
        if not m or m.group(2) not in STATUSES:
            bad.append(raw[:120])
            continue
        at = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc)
        lines.append({"at": at, "status": m.group(2), "changed": m.group(3)})
    return {"tool": tool.group(1) if tool else None, "open": bool(opened and opened.group(1) == "yes"), "lines": lines, "bad": bad}


def first_two(name):
    """The host's firstTwo (core agent-opportunity.ts, 4 Dec 2026): an `opp-<agent>-<n>` name is that item's alone, so its
    key is `opp-<agent>-<n>`; any other name, its first two tokens. Before 4 Dec this copy kept the old rule and read
    547's opp-547-38-gfx950-mi355x-summary as a sibling of opp-547-824-uniswap-v4-upgrade-watch (guard 197, 4 Dec)."""
    m = re.match(r"^opp-\d+-\d+(?=[-_]|$)", name, re.I)
    if m:
        return m.group(0).lower()
    return "-".join([p for p in re.split(r"[-_]+", name.lower()) if p][:2])


def sibling(new, tool):
    """The host's name rule (agentOppFamilies): a hyphen prefix of the older tool, or the same first two tokens."""
    if new == tool:
        return False
    return new.lower().startswith(tool.lower() + "-") or ("-" in first_two(new) and first_two(new) == first_two(tool))


def tool_paths(commit):
    """{tool: [paths]} a commit really changed under tools/, the host's own writes left out."""
    if commit["subject"].startswith("HivemindOS "):
        return {}
    out = {}
    for _, p in commit["files"]:
        parts = p.split("/")
        if parts[0] == "tools" and len(parts) >= 3 and parts[-1] not in NOT_A_CHANGE and p not in HOST_FILES:
            out.setdefault(parts[1], []).append(p)
    return out


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Repo:
    """One clone's history and files, read with git only."""

    def __init__(self, path, since):
        self.path = path
        git_history.prefetch(path, since, ["progress/"])
        self.commits = git_history.commits(path, since)
        self.head = git_history.git(path, "rev-parse", "HEAD").strip()

    def ls(self, rev, folder):
        out = git_history.git(self.path, "ls-tree", "--name-only", f"{rev}", f"{folder}/", check=False)
        return {line[len(folder) + 1:] for line in out.splitlines() if line.startswith(folder + "/")}

    def has_parent(self, rev):
        return subprocess.run(["git", "-C", self.path, "rev-parse", "--verify", "-q", f"{rev}^"], capture_output=True).returncode == 0

    def read(self, specs):
        return git_history.show_many(self.path, specs)


def check(repo, now, since=START):
    """Every problem in one repository: [{guard, kind, tool?, commit?, at, ...}]."""
    problems = []
    since_t = git_history.ts(since + "T00:00:00Z") if len(since) == 10 else git_history.ts(since)
    commits = [c for c in repo.commits if c["at"] >= since_t]
    head_progress = {n[:-3] for n in repo.ls(repo.head, "progress") if n.endswith(".md")}
    head_tools = repo.ls(repo.head, "tools")

    # guard 195: a tool changed in the last 24 h (and more than one check-in ago) with no progress file
    seen = {}
    for c in commits:
        if now - datetime.timedelta(hours=24) <= c["at"] <= now - CHECK_IN:
            for tool in tool_paths(c):
                seen[tool] = c
    for tool, c in sorted(seen.items()):
        if tool in head_tools and tool not in head_progress:
            problems.append({"guard": "195", "kind": "missing-progress", "tool": tool, "commit": c["h"][:12], "at": stamp(c["at"]),
                             "detail": f"tools/{tool}/ changed at {stamp(c['at'])} ({c['subject'][:80]}) and there is no progress/{tool}.md"})

    # guard 196: a commit whose only change is under progress/
    for c in commits:
        paths = [p for _, p in c["files"]]
        if paths and all(p.startswith("progress/") for p in paths):
            problems.append({"guard": "196", "kind": "progress-only", "commit": c["h"][:12], "at": stamp(c["at"]),
                             "detail": f"{c['subject'][:80]}: {', '.join(paths)}"})

    # guard 197 (a): an open file that has stalled with no flag, judged only as far as the day receipts reach
    texts = repo.read([f"{repo.head}:progress/{t}.md" for t in sorted(head_progress)])
    for name in sorted(head_progress):
        info = parse(texts.get(f"{repo.head}:progress/{name}.md") or "")
        tool = info["tool"] or name
        if not info["open"]:
            continue
        if not info["lines"]:
            problems.append({"guard": "197", "kind": "unreadable", "tool": tool, "at": stamp(now),
                             "detail": f"progress/{name}.md is open and has no line this reader parses: {info['bad'][:1]}"})
            continue
        last = info["lines"][-1]
        limit = STALL_RUNNER if last["status"] == "waiting-runner" else STALL
        due = last["at"] + deadline(limit)
        reach = receipts_reach(repo)
        if reach is None or reach < due or any(c["at"] > last["at"] and tool in tool_paths(c) for c in repo.commits):
            continue
        receipts = work_receipts(repo, last["at"])
        if any(FLAGGED.match(r["text"]) and FLAGGED.match(r["text"]).group(1) == tool and r["at"] >= last["at"] for r in receipts):
            continue
        went_on = [r for r in receipts if due < r["at"] <= reach and not SKIP_RECEIPT.match(r["text"])]
        if not went_on:
            continue
        problems.append({"guard": "197", "kind": "stalled", "tool": tool, "at": stamp(due),
                         "detail": f"progress/{name}.md is open; its newest line ({stamp(last['at'])}, {last['status']}) had no change to "
                                   f"tools/{tool}/ by {stamp(due)} ({limit} check-ins, twice over), the agent went on working "
                                   f"({len(went_on)} receipts after that, to {stamp(reach)}), and no Flagged receipt"})

    # guard 197 (b): a sibling folder made while the tool's progress file was open
    for i, c in enumerate(commits):
        added = {p.split("/")[1] for st, p in c["files"] if st == "A" and p.startswith("tools/") and p.count("/") >= 2}
        if not added or not repo.has_parent(c["h"]):
            continue
        before = repo.ls(f"{c['h']}^", "tools")
        new = sorted(a for a in added if a not in before)
        if not new:
            continue
        names = sorted(n[:-3] for n in repo.ls(f"{c['h']}^", "progress") if n.endswith(".md"))
        files = repo.read([f"{c['h']}^:progress/{n}.md" for n in names])
        for n in names:
            info = parse(files.get(f"{c['h']}^:progress/{n}.md") or "")
            tool = info["tool"] or n
            if not info["open"]:
                continue
            for folder in new:
                if sibling(folder, tool):
                    problems.append({"guard": "197", "kind": "sibling", "tool": tool, "commit": c["h"][:12], "at": stamp(c["at"]),
                                     "detail": f"tools/{folder}/ was first committed while progress/{n}.md (tools/{tool}/) was open"})
    return problems


def receipts_reach(repo):
    """When the day receipts were last committed: they are complete up to then (the host writes them once a day)."""
    out = git_history.git(repo.path, "log", "-1", "--format=%cI", "HEAD", "--", "logs/work/", check=False).strip()
    return git_history.ts(out) if out else None


def work_receipts(repo, since):
    """Every line of the day receipts (logs/work/<day>.jsonl at HEAD) from `since`'s day on: [{at, text}]."""
    days = sorted(n for n in repo.ls(repo.head, "logs/work") if n.endswith(".jsonl") and n[:10] >= since.strftime("%Y-%m-%d"))
    rows = []
    for text in repo.read([f"{repo.head}:logs/work/{d}" for d in days]).values():
        for raw in (text or "").splitlines():
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            if isinstance(row, dict) and isinstance(row.get("at"), (int, float)) and not isinstance(row.get("at"), bool):
                rows.append({"at": datetime.datetime.fromtimestamp(row["at"] / 1000, datetime.timezone.utc), "text": str(row.get("text") or "")})
    return rows


def judge(problems, guards, judge_days, now):
    """The problems that decide the exit: of the named guards, and for guard 196 only those inside --judge-days."""
    out = []
    for p in problems:
        if p["guard"] not in guards:
            continue
        if p["guard"] == "196" and judge_days is not None:
            inside, _ = git_history.judged([p], judge_days, now=now)
            if not inside:
                continue
        out.append(p)
    return out


# ------------------------------------------------------------------------------------------------------------- org listing
def org_repos(org):
    import security_hygiene
    repos, archived, why = security_hygiene.read_org(org, os.environ.get("GH_TOKEN"))
    if why:
        raise OSError(f"the org listing could not be read: {why}")
    return sorted(full for full, _ in repos if REPO_NAME.match(full.split("/", 1)[1])), archived


def clone(full, into, since):
    path = os.path.join(into, full.split("/", 1)[1])
    shallow = (datetime.date.fromisoformat(since[:10]) - datetime.timedelta(days=1)).isoformat() + "T00:00:00Z"
    if os.path.isdir(os.path.join(path, ".git")):
        git_history.git(path, "fetch", "--quiet", "--filter=blob:none", f"--shallow-since={shallow}", "origin")
        git_history.git(path, "update-ref", "HEAD", "FETCH_HEAD")
        return path
    out = subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", f"--shallow-since={shallow}",
                          f"https://github.com/{full}.git", path], capture_output=True, text=True, timeout=600, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if out.returncode != 0:
        raise OSError(out.stderr.strip()[:200] or "clone failed")
    return path


# ---------------------------------------------------------------------------------------------------------------- fixtures
def replay(steps, into):
    run = lambda *args, env=None: subprocess.run(["git", "-C", into, *args], check=True, capture_output=True, env={**os.environ, **(env or {})})
    run("init", "--quiet")
    for step in steps:
        for path, text in step.get("write", {}).items():
            full = os.path.join(into, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as out:
                out.write(text)
            run("add", path)
        env = {"GIT_AUTHOR_DATE": step["at"], "GIT_COMMITTER_DATE": step["at"], "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
               "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        run("commit", "--quiet", "--allow-empty", "--no-gpg-sign", "-m", step["subject"], env=env)


def fixture_cases():
    with open(os.path.join(FIXTURES, "cases.json"), encoding="utf-8") as f:
        return json.load(f)


def run_case(case):
    tmp = tempfile.mkdtemp(prefix="progress-log-")
    try:
        replay(case["steps"], tmp)
        return check(Repo(tmp, "2026-11-01"), git_history.ts(case["now"]), case.get("since", START))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def self_test():
    data, bad = fixture_cases(), []
    for case in data["cases"]:
        got = sorted([p["guard"], p["kind"], p.get("tool")] for p in run_case(case))
        want = sorted(list(w) for w in case["want"])
        if got != want:
            bad.append(f"{case['name']}: got {got}, want {want}")
    # the line format, against the host's own line (agentProgressLineText) as it stands in hivepunk-547 at 7afe354
    real = data["realFile"]
    info = parse(real)
    if not (info["open"] and info["tool"] == "gfx950-step-headings-check" and len(info["lines"]) == 1 and info["lines"][0]["status"] == "building" and not info["bad"]):
        bad.append(f"the host's real file: got {info}")
    for a, b, want in (("uniswap-v4-upgrade-watch-2", "uniswap-v4-upgrade-watch", True), ("uniswap-v4-hooks", "uniswap-v4-upgrade-watch", True),
                       ("csv-schema-check", "uniswap-v4-upgrade-watch", False), ("hf-card-lint-action", "hf-dataset-card-lint", False),
                       ("opp-547-38-gfx950-mi355x-summary", "opp-547-824-uniswap-v4-upgrade-watch", False),
                       ("opp-547-38-gfx950-summary-v2", "opp-547-38-gfx950-mi355x-summary", True), ("opp-547-38-gfx950-mi355x-summary-2", "opp-547-38-gfx950-mi355x-summary", True)):
        if sibling(a, b) != want:
            bad.append(f"sibling({a}, {b}): got {not want}, want {want}")
    total = len(data["cases"]) + 8
    for line in bad:
        print("FAIL", line)
    print(f"progress log self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    since, days, guards, now, org, into, dirs, it = START, None, [], None, None, None, [], iter(argv)
    for a in it:
        if a == "--since":
            since = next(it)
        elif a == "--judge-days":
            days = int(next(it))
        elif a == "--guard":
            guards.append(next(it))
        elif a == "--now":
            now = git_history.ts(next(it))
        elif a == "--org":
            org = next(it)
        elif a == "--into":
            into = next(it)
        else:
            dirs.append(a)
    guards = [g for g in guards if g in GUARDS] or list(GUARDS)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    unread, archived = [], []
    if org:
        if not into:
            print("--org needs --into DIR", file=sys.stderr)
            return 2
        os.makedirs(into, exist_ok=True)
        try:
            listed, archived = org_repos(org)
        except OSError as error:
            print(f"STOP {error}", file=sys.stderr)
            return 2
        for full in listed:
            try:
                dirs.append(clone(full, into, since))
            except (OSError, subprocess.SubprocessError) as error:
                unread.append(f"{full}: {error}")
    if not dirs and not unread:
        print(__doc__)
        return 2
    reports, deciding = [], []
    for d in dirs:
        name = os.path.basename(os.path.normpath(d))
        try:
            problems = check(Repo(d, since), now, since)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            unread.append(f"{name}: {error}")
            continue
        judged = judge(problems, guards, days, now)
        deciding += judged
        reports.append({"repo": name, "problems": problems, "judged": len(judged)})
    print(json.dumps({"since": since, "judgeDays": days, "guards": guards, "now": stamp(now), "repos": reports, "unread": unread, "archivedSkipped": archived}, indent=2))
    for r in reports:
        counts = {g: sum(1 for p in r["problems"] if p["guard"] == g) for g in GUARDS}
        print(f"{r['repo']}: guard 195 {counts['195']}, 196 {counts['196']}, 197 {counts['197']}; {r['judged']} decide the exit", file=sys.stderr)
        for p in r["problems"]:
            print(f"  guard {p['guard']} {p['kind']} {p.get('tool') or ''} {p.get('commit') or ''} {p['at']}: {p['detail']}", file=sys.stderr)
    for u in unread:
        print(f"STOP could not read {u}", file=sys.stderr)
    print(f"progress log: {len(reports)} repositories, {sum(len(r['problems']) for r in reports)} problems, {len(deciding)} decide the exit "
          f"(guards {', '.join(guards)}{f', guard 196 judged on the last {days} days' if days is not None and '196' in guards else ''}), {len(unread)} unread", file=sys.stderr)
    return 2 if unread else 1 if deciding else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
