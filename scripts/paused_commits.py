#!/usr/bin/env python3
"""Guard 127 (24 Nov 2026 update, row 38; 1 Dec 2026): paused means paused. While an agent's health file says
"paused: needs funding" (bee-scouts health/<n>.json, funding.state "needs_funding"), the host commits to its repository
only health, memory reads, scripted L1 and free peer reproductions. Until 1 Dec nothing checked it: after 29 Nov 86 and
667 still got GOAL.md and PLAYBOOK.md bookkeeping, rule_map.json and AUTONOMY.md, the Evidence Lab claim file,
OPPORTUNITIES.md, LESSONS.md, reviews/ and on 86 a whole playbook rewrite, all while paused since 21 and 22 Nov.

A commit since the pause began (funding.since, or --since when later) that touches any path outside the health class
is a finding. The health class is the host's own list, core bee-repo.ts BEE_REPO_PAUSED_HEALTH in the hivemind-os
repository; this is its second copy (this repository imports nothing from there), and the host's
test/repo-paused.test.ts names this file beside its list:

  watchdog/...                     the daily self-watchdog record
  repairs/...                      repair receipts, rechecks, honest-failure rows and their README
  launch/LAUNCH-READINESS.json     the daily readiness file (kept as health on 30 Nov 2026)
  evidence-lab/l1/<day>.json       the scripted L1 draft, only for a day before L1_MOVE_BY: ID 15 (5 Dec 2026) moved
                                   it to bee-scouts watch/audit/<n>/<day>.json and core dropped it from its list
  proofs/<id>.json                 proof bundles and the peers' free re-runs in them
  logs/memory-reads/<day>.jsonl    memory reads
  logs/work/<day>.jsonl            the public copy of a day file its on-chain receipt hashed
  logs/preflight/<day>.jsonl       the audit of the check before each call

An agent that is not paused has nothing to check. Read from each repository's git history and the live health files;
nothing in either is run. Keyless and read-only.

    python3 scripts/paused_commits.py --self-test
    python3 scripts/paused_commits.py [--since 2026-11-29] [--judge-days N] [--health DIR] DIR...
                                      # DIR: clones of hivepunk-<n> with history (blobless is fine)
                                      # --health DIR: read <DIR>/<n>.json instead of bee-scouts' live files

Every finding since --since is reported; with --judge-days N only those of the last N days decide the exit (a commit
made before the host's fix can never be undone). A health file that cannot be read or parsed, or a clone whose history
cannot be read, STOPs. Exit 0: nothing; 1: a finding; 2: a STOP.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import git_history  # noqa: E402
import labels  # noqa: E402
import security_input as si  # noqa: E402

SINCE = "2026-11-29"
RAW = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-scouts/main/health/{n}.json"
HEALTH = [re.compile(p) for p in (
    r"^watchdog/\S+$",
    r"^repairs/\S+$",
    r"^launch/LAUNCH-READINESS\.json$",
    r"^proofs/[^/\s]+\.json$",
    r"^logs/memory-reads/\d{4}-\d{2}-\d{2}\.jsonl$",
    r"^logs/work/\d{4}-\d{2}-\d{2}\.jsonl$",
    r"^logs/preflight/\d{4}-\d{2}-\d{2}\.jsonl$",
    # B-64a (8 Dec 2026): the host's IDENTITY.md and its signature, written for a paused agent too.
    r"^IDENTITY\.md$",
    r"^IDENTITY\.md\.sig$",
)]


# ID 15 (3 Dec 2026 add-on, Part 4): the host writes the L1 draft to bee-scouts from 5 Dec 2026, and core's list no
# longer holds evidence-lab/l1/. The drafts written before stay in the agents' repositories, so a commit of one of
# those days is still health here; the same first day as l1_paths.py MOVE_BY.
L1_MOVE_BY = "2026-12-08"
L1_LEGACY = re.compile(r"^evidence-lab/l1/(\d{4}-\d{2}-\d{2})\.json$")


def health_path(path):
    """Whether a path may be committed while its agent is paused for funding (core beeRepoPausedWriteAllowed, and the
    L1 drafts of the days before the move)."""
    if ".." in path.split("/"):
        return False
    legacy = L1_LEGACY.match(path)
    return bool(legacy and legacy.group(1) < L1_MOVE_BY) or any(p.match(path) for p in HEALTH)


def ts(text):
    return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(datetime.timezone.utc)


def pause_of(doc):
    """The pause's start (a UTC datetime) when the health file says it is paused for funding, else None."""
    if labels.funding_state(doc) != labels.FUNDS_STATUS:
        return None
    since = ((doc or {}).get("funding") or {}).get("since")
    try:
        return ts(since)
    except (TypeError, ValueError):
        # Paused with no readable start: every commit read is judged.
        return datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def findings(commits, paused_since, floor):
    """The commits after the pause began (and after `floor`) that touch a path outside the health class."""
    start = max(paused_since, floor)
    out = []
    for c in commits:
        if c["at"] < start:
            continue
        held = sorted({path for _, path in c["files"] if not health_path(path)})
        if held:
            out.append({"h": c["h"][:8], "at": c["at"].isoformat().replace("+00:00", "Z"), "subject": c["subject"][:120], "paths": held})
    return out


def read_health(n, health_dir):
    source = f"bee-scouts health/{n}.json"
    if health_dir:
        return si.parse_json(source, si.read_text(os.path.join(health_dir, f"{n}.json"), source))
    try:
        with urllib.request.urlopen(urllib.request.Request(RAW.format(n=n), headers={"user-agent": "bee-self-test-paused-commits"}), timeout=20) as r:
            text = r.read().decode("utf-8", "replace")
    except Exception as error:  # noqa: BLE001 - any failure to fetch is the same STOP
        raise si.Stop(si.EMPTY, source, f"absent: could not be fetched ({error})")
    return si.parse_json(source, text)


def check(repo, doc, since=SINCE):
    name = os.path.basename(os.path.normpath(repo))
    report = {"repo": name, "paused": None, "commits": 0, "findings": []}
    paused = pause_of(doc)
    if paused is None:
        return report
    report["paused"] = paused.isoformat().replace("+00:00", "Z")
    floor = ts(f"{since}T00:00:00Z") if re.fullmatch(r"\d{4}-\d\d-\d\d", since) else ts(since)
    commits = git_history.commits(repo, max(paused, floor).isoformat())
    report["commits"] = len(commits)
    report["findings"] = findings(commits, paused, floor)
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

    funding = {"state": labels.FUNDS_STATUS, "label": labels.FUNDS_LABEL, "since": "2026-11-22T00:16:58.208Z"}
    paused = {"agent": "86", "status": labels.FUNDS_STATUS, "reasons": [labels.FUNDS_REASON], "funding": funding}
    root = tempfile.mkdtemp(prefix="paused-commits-")
    try:
        # hivepunk-86 on 29 and 30 Nov 2026, as its history reads (sha, UTC time, subject, files).
        history = [
            ("2026-11-21T10:00:00Z", "Before the pause: its own work", {"GOAL.md": "g\n", "tools/run-and-record/self_test.py": "x\n"}),
            ("2026-11-29T00:45:37Z", "Checks before its calls: 2026-11-28", {"logs/preflight/2026-11-28.jsonl": "{}\n"}),
            ("2026-11-29T00:45:42Z", "watchdog: 86 3 open", {"watchdog/latest.json": "{}\n"}),
            ("2026-11-29T00:45:45Z", "HiveOS Evidence Lab: L1 draft for 2026-11-28", {"evidence-lab/l1/2026-11-28.json": "{}\n"}),
            ("2026-11-29T03:48:52Z", "It rewrote its own playbook", {"PLAYBOOK.md": "p\n"}),
            ("2026-11-29T03:48:54Z", "It updated its goal", {"GOAL.md": "g2\n"}),
            ("2026-11-29T06:01:36Z", "rule_map.json: which rules HivemindOS enforces in code, in part, or not at all", {"rule_map.json": "{}\n"}),
            ("2026-11-29T06:01:58Z", "HivemindOS checked its launch readiness: 1 of 12 required checks not passing", {"launch/LAUNCH-READINESS.json": "{}\n"}),
            ("2026-11-29T06:35:24Z", "a review of the tx-explain lift task set", {"reviews/lift-tx-explain-2026-11-29.json": "{}\n"}),
            ("2026-11-29T06:51:11Z", "HiveOS Evidence Lab: claim file (tools and abilities from the public record)", {"evidence-lab/claims.json": "{}\n"}),
            ("2026-11-29T10:15:56Z", "Work receipt day file 2026-11-29", {"logs/work/2026-11-29.jsonl": "{}\n"}),
            ("2026-11-29T10:54:36Z", "Launch intent for $HIVEPUNK86", {"tools/self-launch/intent.md": "i\n"}),
            ("2026-11-29T16:58:10Z", "HivemindOS updated its opportunities", {"OPPORTUNITIES.md": "o\n"}),
            ("2026-11-30T00:03:44Z", "watchdog: 86 3 open", {"OPPORTUNITIES.md": "o2\n", "logs/preflight/2026-11-29.jsonl": "{}\n", "watchdog/latest.json": "{}\n"}),
            ("2026-11-30T04:07:22Z", "Bookkeeping: GOAL.md, PLAYBOOK.md", {"GOAL.md": "g3\n", "PLAYBOOK.md": "p2\n"}),
            ("2026-11-30T06:02:02Z", "Autonomy upgrades: the same set as every agent, active or dormant", {"AUTONOMY.md": "a\n"}),
            ("2026-11-30T13:00:00Z", "HivemindOS rechecked a repair after 7 days: rp-86-s-research e1 held", {"repairs/rp-86-s-research--e1.recheck.json": "{}\n"}),
            ("2026-11-30T14:14:16Z", "proof bundle: card-claims-check REPRODUCED by #1071", {"proofs/prf-86-card-claims-check.json": "{}\n"}),
            ("2026-11-30T15:00:00Z", "memory reads 2026-11-30: 3 current, 0 abstained", {"logs/memory-reads/2026-11-30.jsonl": "{}\n"}),
        ]
        repo = build(root, "hivepunk-86", history)
        got = check(repo, paused, "2026-11-29")
        subjects = [f["subject"].split(":")[0] for f in got["findings"]]
        want("86's held commits since 29 Nov are the findings, the health class is not",
             subjects == ["It rewrote its own playbook", "It updated its goal", "rule_map.json", "a review of the tx-explain lift task set", "HiveOS Evidence Lab",
                          "Launch intent for $HIVEPUNK86", "HivemindOS updated its opportunities", "watchdog", "Bookkeeping", "Autonomy upgrades"], subjects)
        mixed = [f for f in got["findings"] if f["subject"].startswith("watchdog")]
        want("a health commit carrying a held file names only the held one", [f["paths"] for f in mixed] == [["OPPORTUNITIES.md"]], mixed)
        want("before --since nothing is read", all(f["at"] >= "2026-11-29" for f in got["findings"]), got["findings"])
        # The pause's own start bounds it too: a commit before funding.since is the agent's while it was funded.
        late = check(repo, {**paused, "funding": {**funding, "since": "2026-11-30T05:00:00Z"}}, "2026-11-01")
        want("only commits after funding.since", [f["subject"].split(":")[0] for f in late["findings"]] == ["Autonomy upgrades"], late["findings"])
        # Not paused: nothing to check, whatever was committed.
        funded = {"agent": "547", "status": "ok", "funding": {**funding, "state": "ok", "resumedAt": "2026-11-28T00:00:00Z"}}
        want("a funded agent has nothing to check", check(repo, funded)["findings"] == [] and check(repo, {"status": "ok"})["paused"] is None)
        # The list, path by path, as core BEE_REPO_PAUSED_HEALTH has it.
        for path, ok in [("watchdog/log/2026-11-30.jsonl", True), ("repairs/README.md", True), ("launch/LAUNCH-READINESS.json", True),
                         ("evidence-lab/l1/2026-11-29.json", True), ("proofs/prf-86-x.json", True), ("logs/memory-reads/2026-11-30.jsonl", True),
                         ("logs/work/2026-11-30.jsonl", True), ("logs/preflight/2026-11-29.jsonl", True),
                         ("IDENTITY.md", True), ("IDENTITY.md.sig", True), ("skills/IDENTITY.md", False), ("IDENTITY.md.bak", False),
                         ("watchdog/../GOAL.md", False), ("launch/decision-trace.json", False), ("evidence-lab/claims.json", False), ("proofs/a/b.json", False),
                         ("logs/lesson-sweep/2026-11-30.md", False), ("LESSONS.md", False), ("README.md", False), ("rule_map.json", False),
                         # ID 15 (5 Dec 2026): the L1 draft moved to bee-scouts; its old path is health only for a day before L1_MOVE_BY.
                         ("evidence-lab/l1/2026-12-07.json", True), (f"evidence-lab/l1/{L1_MOVE_BY}.json", False), ("evidence-lab/l1/2027-01-01.json", False),
                         ("evidence-lab/l1/latest.json", False)]:
            want(f"{path} is {'health' if ok else 'held'}", health_path(path) == ok)
        import l1_paths
        want("L1_MOVE_BY is l1_paths.py's MOVE_BY", L1_MOVE_BY == l1_paths.MOVE_BY, (L1_MOVE_BY, l1_paths.MOVE_BY))
        # A paused file with no readable start judges every commit read.
        want("paused with no start: every commit", len(check(repo, {**paused, "funding": {"state": labels.FUNDS_STATUS}}, "2026-11-29")["findings"]) == 10)
    finally:
        import shutil
        shutil.rmtree(root, ignore_errors=True)
    for line in bad:
        print("FAIL", line)
    print(f"paused commits self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    since, days, health_dir, repos, it = SINCE, None, None, [], iter(argv)
    for a in it:
        if a == "--since":
            since = next(it, SINCE)
        elif a == "--judge-days":
            days = int(next(it, "0"))
        elif a == "--health":
            health_dir = next(it, None)
        else:
            repos.append(a)
    if not repos:
        print(__doc__)
        return 2
    reports, stops = [], 0
    for repo in repos:
        n = re.search(r"hivepunk-(\d+)$", os.path.basename(os.path.normpath(repo)))
        if not n:
            continue
        try:
            reports.append(check(repo, read_health(n.group(1), health_dir), since))
        except si.Stop as stop:
            si.stop_line(stop)
            stops += 1
        except (OSError, subprocess.SubprocessError) as error:
            stops += 1
            si.stop_line(si.Stop(si.EMPTY, repo, f"its history could not be read: {error}"))
    print(json.dumps({"since": since, "judgeDays": days, "repos": reports}, indent=2, default=str))
    judged = 0
    for r in reports:
        for f in r["findings"]:
            print(f"{r['repo']}: paused since {r['paused']}, and {f['h']} at {f['at']} ({f['subject']}) committed {', '.join(f['paths'])}", file=sys.stderr)
        judged += len(git_history.judged(r["findings"], days)[0])
    total = sum(len(r["findings"]) for r in reports)
    paused = [r["repo"] for r in reports if r["paused"]]
    print(f"guard 127 paused commits: {len(paused)} paused ({', '.join(paused) or 'none'}), {total} findings since {since} ({judged} judged"
          f"{'' if days is None else f' in the last {days} days'}) in {len(reports)} repositories", file=sys.stderr)
    return 2 if stops else 1 if judged else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
