#!/usr/bin/env python3
"""HB-074: a scheduled workflow that has not run within its period plus a grace is flagged.

GitHub starts this repository's scheduled runs hours late (host-checks, cron 06:40, ran at 14:54 UTC on 22 Nov 2026), so
the grace is 12 hours: a run inside it is late by GitHub's habit, not missing.

Manual-only (24 Nov 2026 update, row 39, guard 129): a workflow with no `schedule:` trigger is never timed, and is
never counted as observed. One that the agents service dispatches (`repository_dispatch`: self-test, rescore) is
`dispatched`. Any other with no run in 14 days must say so in its name, `name: <name> (manual-only)`, which is what the
Actions list shows a reader: it is then `manual_only`. One with no run in 14 days and no label is `unlabelled_manual`,
and a label on a workflow that has a schedule is `label_contradicts_schedule`; both are problems.

    python3 scripts/workflow_age.py --self-test                # the fixtures only, no network
    python3 scripts/workflow_age.py OWNER/REPO [WORKFLOW_DIR]  # needs GH_TOKEN for the Actions API
    python3 scripts/workflow_age.py --guard-414 OWNER/REPO [WORKFLOW_DIR]
    python3 scripts/workflow_age.py --keep OWNER/REPO [WORKFLOW_DIR] [--dry-run]
    python3 scripts/workflow_age.py --streak OWNER/REPO       # guard 455, needs GH_TOKEN

Guard 455 (2 Dec 2026 dev update row 221, 3 Dec add-on): skill-install's streak line. It stays a repair until the
newest STREAK (3) completed clock-started runs of skill-install.yml (SCHEDULED_EVENTS, as guard 414 counts them) all
concluded `success`. Only a run's conclusion is read: an annotation naming the failing line helps diagnose a failed run
and never closes the line, however complete it is. A run still in progress is not counted yet; a cancelled or skipped
run breaks the streak like a failure. Exit 1 while the line is open, 0 once it is closed, 2 when the runs could not be
read.

Guard 414 (1 Dec 2026 dev update, section 104; HB-123 and HB-124): skill-install.yml and runtime-verdict.yml also run
on every push, and a push run of skill-install checks only this repository's own lines, so "a run of any event" above
said ok while neither had ever done its scheduled work. For the workflows in SCHEDULED_WORK, --guard-414 counts only a
successful run started by a clock: GitHub's `schedule`, or the agents service's daily `repository_dispatch` (its own
clock, used because this repository's crons start 9 to 13 hours late and drop slots). A push, a pull request or a
person's dispatch is not one. Past its first due time plus the grace with no such run: no_scheduled_success; one before,
but none since the newest settled slot: scheduled_success_late. Either fails the check: a repair for the host, never a
stop for an agent.

--keep (2 Dec 2026 dev update, section 116, row 217: HB-074 failed on 2 Dec because GitHub dropped cross-rerun-intake's
1 Dec slot, and host-checks itself got no scheduled run that day): run each hour by schedule-keeper.yml, which the
agents service's hourly twigpine-mirror dispatch starts. A daily or weekly schedule whose newest slot is more than
KEEP_AFTER (10 hours) old with no run since it is started once: by repository_dispatch with the workflow's own type (its file name)
when it has one, which is a clock-started run for guard 414 too, else by workflow_dispatch. A workflow whose
workflow_dispatch needs an input and has no type of its own name (outside-seed) is never started here, and says so.
A later hour sees the run it started and does nothing. Exit 0 unless the Actions API could not be read (2).

A run of any event counts as a run: a dispatch that did the work is the work done. States: ok, not_due_yet, late (it ran
before, not within its period plus the grace), late_never_ran (due, past the grace, and no run ever), unsupported (a cron
this reader cannot time), and for a workflow with no schedule dispatched, manual_only, unlabelled_manual or
label_contradicts_schedule. Exit 0: none late and no label problem. 1: one is. 2: something could not be read.
"""
import datetime as dt
import glob
import json
import os
import re
import subprocess
import sys

GRACE = dt.timedelta(hours=12)
CRON = re.compile(r"""^\s*-\s*cron:\s*["']([^"']+)["']""", re.M)
NAME = re.compile(r"^name:\s*(.+?)\s*$", re.M)
DISPATCHED = re.compile(r"^\s*repository_dispatch\s*:", re.M)
LABEL = "(manual-only)"
MANUAL_DAYS = 14
UTC = dt.timezone.utc


def parse_time(text):
    return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ") if when else None


def cron_shape(expr):
    """(minute, hour, weekday or None) for a daily or weekly cron, else None. Cron weekdays: 0 or 7 is Sunday."""
    parts = expr.split()
    if len(parts) != 5 or parts[2] != "*" or parts[3] != "*" or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    if parts[4] == "*":
        return int(parts[0]), int(parts[1]), None
    return (int(parts[0]), int(parts[1]), int(parts[4]) % 7) if parts[4].isdigit() else None


def last_due(shape, now):
    """The newest time this cron was due at or before `now`."""
    minute, hour, weekday = shape
    when = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if weekday is None:
        return when if when <= now else when - dt.timedelta(days=1)
    when -= dt.timedelta(days=((when.weekday() + 1) % 7 - weekday) % 7)
    return when if when <= now else when - dt.timedelta(days=7)


def first_due(shape, added):
    """The first time this cron was due after the workflow was added."""
    period = dt.timedelta(days=1 if shape[2] is None else 7)
    return last_due(shape, added) + period


def state_of(expr, added, last_run, now):
    """One schedule's state. `added`: when the workflow file first landed. `last_run`: its newest run of any event."""
    shape = cron_shape(expr)
    if not shape:
        return {"state": "unsupported", "cron": expr}
    due = last_due(shape, now)
    out = {"cron": expr, "lastDue": iso(due), "lastRun": iso(last_run)}
    if first_due(shape, added) > now - GRACE:
        return {**out, "state": "not_due_yet" if not last_run or last_run < due else "ok"}
    # The newest slot whose grace has ended must have a run at or after it.
    settled = due if due <= now - GRACE else due - dt.timedelta(days=1 if shape[2] is None else 7)
    if last_run and last_run >= settled:
        return {**out, "state": "ok"}
    return {**out, "state": "late" if last_run else "late_never_ran"}


def manual_state(name, has_schedule, dispatched, last_run, now):
    """Row 39, guard 129: the state of a workflow's label, or None for a scheduled one with no label."""
    labelled = name.endswith(LABEL)
    if has_schedule:
        return {"state": "label_contradicts_schedule"} if labelled else None
    if dispatched and not labelled:
        return {"state": "dispatched", "lastRun": iso(last_run)}
    if labelled:
        return {"state": "manual_only", "lastRun": iso(last_run)}
    if last_run and last_run >= now - dt.timedelta(days=MANUAL_DAYS):
        return {"state": "ran_lately", "lastRun": iso(last_run)}
    return {"state": "unlabelled_manual", "lastRun": iso(last_run)}


PROBLEMS = ("late", "late_never_ran", "unlabelled_manual", "label_contradicts_schedule")

# Guard 414: workflows whose push runs do not do the scheduled run's work, and the events that count as that work.
SCHEDULED_WORK = ("skill-install.yml", "runtime-verdict.yml")
SCHEDULED_EVENTS = ("schedule", "repository_dispatch")
GUARD_414_PROBLEMS = ("no_scheduled_success", "scheduled_success_late")


def newest_scheduled_success(runs):
    """The newest successful run started by a clock, from Actions API run objects, or None."""
    times = [parse_time(r["created_at"]) for r in runs
             if r.get("event") in SCHEDULED_EVENTS and r.get("conclusion") == "success" and r.get("created_at")]
    return max(times) if times else None


def scheduled_state(expr, added, last_ok, now):
    """Guard 414: one schedule's state, timed on its newest successful clock-started run only."""
    got = dict(state_of(expr, added, last_ok, now))
    got["lastScheduledSuccess"] = got.pop("lastRun", None)
    got["state"] = {"late_never_ran": "no_scheduled_success", "late": "scheduled_success_late"}.get(got["state"], got["state"])
    return {**got, "guard": 414}


# GitHub starts this repository's crons up to ~21 hours late (host-checks' 1 Dec 06:40 slot ran at 03:35 UTC on 2 Dec),
# so the keeper waits 10 hours, inside HB-074's 12-hour grace: a slot GitHub merely delays is usually not started twice.
KEEP_AFTER = dt.timedelta(hours=10)
WORKFLOW_DISPATCH = re.compile(r"^\s*workflow_dispatch\s*:", re.M)
DISPATCH_TYPES = re.compile(r"^\s*repository_dispatch\s*:\s*\n\s*types\s*:\s*\[([^\]]*)\]", re.M)


def keep_how(name, text):
    """How the keeper may start one workflow: ("repository_dispatch", type), ("workflow_dispatch", None) or (None, why)."""
    stem = name.rsplit(".", 1)[0]
    types = [t.strip().strip("\"'") for m in DISPATCH_TYPES.finditer(text) for t in m.group(1).split(",")]
    if stem in types:
        return "repository_dispatch", stem
    found = WORKFLOW_DISPATCH.search(text)
    if found:
        block = text[found.end():]
        block = block[:re.search(r"^\s{0,2}\S", block[1:], re.M).start() + 1] if re.search(r"^\s{0,2}\S", block[1:], re.M) else block
        if re.search(r"required\s*:\s*true", block):
            return None, "its workflow_dispatch needs an input and it has no dispatch type of its own name"
        return "workflow_dispatch", None
    return None, "it has no workflow_dispatch and no dispatch type of its own name"


def keep_due(expr, last_run, now):
    """The slot to start a schedule for, or None: its newest slot is over KEEP_AFTER old and nothing ran since."""
    shape = cron_shape(expr)
    if not shape:
        return None
    due = last_due(shape, now)
    if now - due < KEEP_AFTER or (last_run and last_run >= due):
        return None
    return due


def keep(argv):
    """Start each schedule GitHub dropped (see --keep above)."""
    dry = "--dry-run" in argv
    argv = [a for a in argv if a != "--dry-run"]
    if not argv:
        print(__doc__)
        return 2
    repo, folder = argv[0], argv[1] if len(argv) > 1 else ".github/workflows"
    now, unread, started = dt.datetime.now(UTC), 0, []
    for path in sorted(glob.glob(os.path.join(folder, "*.yml"))):
        text, name = open(path, encoding="utf-8").read(), os.path.basename(path)
        crons = [c for c in CRON.findall(text) if cron_shape(c)]
        if not crons or name == "schedule-keeper.yml":
            continue
        how, what = keep_how(name, text)
        try:
            # Guard 414's workflows: only a clock-started run (any conclusion) is their scheduled work; a push is not.
            if name in SCHEDULED_WORK:
                runs = [r for e in SCHEDULED_EVENTS for r in gh(f"repos/{repo}/actions/workflows/{name}/runs?event={e}&per_page=1").get("workflow_runs") or []]
                last = max((parse_time(r["created_at"]) for r in runs), default=None)
            else:
                last = newest_run(repo, name)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            unread += 1
            print(f"could not read {name}: {error}", file=sys.stderr)
            continue
        due = min(filter(None, (keep_due(c, last, now) for c in crons)), default=None)
        if due is None:
            continue
        if how is None:
            print(f"{name}: no run since its slot {iso(due)}, and the keeper cannot start it: {what}")
            continue
        line = f"{name}: no run since its slot {iso(due)} (last {iso(last)}): started by {how}" + (f" {what}" if what else "")
        if not dry:
            cmd = (["gh", "api", "-X", "POST", f"repos/{repo}/dispatches", "-f", f"event_type={what}"] if how == "repository_dispatch"
                   else ["gh", "workflow", "run", name, "--repo", repo, "--ref", "main"])
            try:
                subprocess.run(cmd, capture_output=True, check=True, timeout=60, text=True)
            except subprocess.SubprocessError as error:
                unread += 1
                print(f"{name}: could not be started: {error}", file=sys.stderr)
                continue
        started.append(name)
        print(line + (" (dry run)" if dry else ""))
    print(f"schedule keeper: {len(started)} started ({', '.join(started) or 'none'})", file=sys.stderr)
    return 2 if unread else 0


STREAK = 3
STREAK_WORKFLOW = "skill-install.yml"


def streak_line(runs, workflow=STREAK_WORKFLOW, need=STREAK):
    """Guard 455: (open, line) from Actions API run objects. Only `event`, `status`, `conclusion` and `created_at` are
    read, never an annotation: a failed run with a full annotation keeps the line open."""
    done = sorted((r for r in runs if r.get("event") in SCHEDULED_EVENTS and r.get("status") == "completed" and r.get("created_at")),
                  key=lambda r: parse_time(r["created_at"]), reverse=True)
    newest = done[:need]
    ok = 0
    for r in newest:
        if r.get("conclusion") != "success":
            break
        ok += 1
    shown = ", ".join(f"{r['created_at']} {r.get('event')} {r.get('conclusion')}" for r in newest) or "none"
    if ok >= need:
        return False, f"guard 455: {workflow}: the newest {need} scheduled runs succeeded ({shown}): the streak line is closed"
    return True, f"guard 455 repair: {workflow}: {ok} of the newest {need} scheduled runs in a row succeeded ({shown}); it stays a repair until {need} in a row do"


def streak(argv):
    if not argv:
        print(__doc__)
        return 2
    repo, runs = argv[0], []
    try:
        for event in SCHEDULED_EVENTS:
            runs += gh(f"repos/{repo}/actions/workflows/{STREAK_WORKFLOW}/runs?event={event}&per_page={STREAK * 3}").get("workflow_runs") or []
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"guard 455: could not read {STREAK_WORKFLOW}'s runs: {error}", file=sys.stderr)
        return 2
    still_open, line = streak_line(runs)
    print(line)
    return 1 if still_open else 0


def gh(path):
    out = subprocess.run(["gh", "api", path], capture_output=True, check=True, timeout=60, text=True)
    return json.loads(out.stdout)


def newest_run(repo, name):
    runs = gh(f"repos/{repo}/actions/workflows/{name}/runs?per_page=1").get("workflow_runs") or []
    return parse_time(runs[0]["created_at"]) if runs else None


def scheduled_runs(repo, name):
    """The newest successful run of each clock event (guard 414), as run objects."""
    out = []
    for event in SCHEDULED_EVENTS:
        out += gh(f"repos/{repo}/actions/workflows/{name}/runs?event={event}&status=success&per_page=1").get("workflow_runs") or []
    return out


def added_at(path):
    folder, base = os.path.split(path)
    out = subprocess.run(["git", "-C", folder, "log", "--diff-filter=A", "--format=%cI", "--", base], capture_output=True, check=True, timeout=30, text=True)
    lines = out.stdout.split()
    return dt.datetime.fromisoformat(lines[-1]).astimezone(UTC) if lines else None


def self_test():
    bad = []

    def want(label, got, state):
        if got["state"] != state:
            bad.append(f"{label}: got {got}")

    t = lambda s: parse_time(s)
    weekly, daily = "35 4 * * 1", "40 6 * * *"  # bazaar-weekly's and host-checks' own crons
    added = t("2026-11-16T14:56:23Z")
    # bazaar-weekly: added Mon 16 Nov after its slot, first due Mon 23 Nov 04:35.
    want("before its first slot", state_of(weekly, added, None, t("2026-11-22T12:00:00Z")), "not_due_yet")
    want("10:07 on its first day is inside GitHub's delay", state_of(weekly, added, None, t("2026-11-23T10:07:00Z")), "not_due_yet")
    want("past the grace with no run ever", state_of(weekly, added, None, t("2026-11-23T16:36:00Z")), "late_never_ran")
    want("ran late on its first day", state_of(weekly, added, t("2026-11-23T13:00:00Z"), t("2026-11-23T16:36:00Z")), "ok")
    want("a push run before its first slot is not that slot's run", state_of(weekly, added, added, t("2026-11-23T16:36:00Z")), "late")
    # host-checks: 8 hours late is fine; a whole day missed is not.
    old = t("2026-11-01T00:00:00Z")
    want("8 h late", state_of(daily, old, t("2026-11-22T14:54:10Z"), t("2026-11-23T10:00:00Z")), "ok")
    want("a day missed", state_of(daily, old, t("2026-11-21T14:54:10Z"), t("2026-11-23T10:00:00Z")), "late")
    want("a dispatch counts as the run", state_of(daily, old, t("2026-11-23T07:00:00Z"), t("2026-11-23T20:00:00Z")), "ok")
    want("a cron it cannot time says so", state_of("*/15 * * * *", old, None, t("2026-11-23T10:00:00Z")), "unsupported")
    if iso(last_due(cron_shape("0 8 * * 0"), t("2026-11-23T10:00:00Z"))) != "2026-11-22T08:00:00Z":
        bad.append("weekday 0 is Sunday")
    if iso(last_due(cron_shape("0 8 * * 7"), t("2026-11-23T10:00:00Z"))) != "2026-11-22T08:00:00Z":
        bad.append("weekday 7 is Sunday")
    # Row 39, guard 129, on this repository's own cases of 24 Nov 2026.
    now = t("2026-11-26T12:00:00Z")
    for label, got, state in [
        ("skill-lift, never run and unlabelled", manual_state("skill-lift", False, False, None, now), "unlabelled_manual"),
        ("no run in 14 days and no label", manual_state("memory-reads", False, False, t("2026-11-09T18:21:16Z"), now), "unlabelled_manual"),
        ("labelled, it is manual_only and never observed", manual_state("skill-lift (manual-only)", False, False, None, now), "manual_only"),
        ("a run inside 14 days is not yet manual", manual_state("verify-sources", False, False, t("2026-11-15T12:21:24Z"), now), "ran_lately"),
        ("the agents service dispatches it", manual_state("rescore", False, True, t("2026-11-26T11:18:13Z"), now), "dispatched"),
        ("a label on a scheduled workflow", manual_state("host-checks (manual-only)", True, False, None, now), "label_contradicts_schedule"),
    ]:
        want(label, got, state)
    if manual_state("host-checks", True, False, None, now) is not None:
        bad.append("a scheduled workflow with no label is timed, not labelled")
    # Guard 414, on skill-install's own dates: added 30 Nov 17:24 UTC, cron 05:35, so first due 1 Dec 05:35.
    install, added414 = "35 5 * * *", t("2026-11-30T17:24:03Z")
    push = {"event": "push", "conclusion": "success", "created_at": "2026-12-01T09:00:00Z"}
    person = {"event": "workflow_dispatch", "conclusion": "success", "created_at": "2026-12-01T14:22:00Z"}
    red = {"event": "repository_dispatch", "conclusion": "failure", "created_at": "2026-12-01T05:36:00Z"}
    host = {"event": "repository_dispatch", "conclusion": "success", "created_at": "2026-12-01T05:36:00Z"}
    cron = {"event": "schedule", "conclusion": "success", "created_at": "2026-12-01T15:10:00Z"}
    if newest_scheduled_success([push, person, red]) is not None:
        bad.append("guard 414: a push, a person's dispatch or a failed run counted as the scheduled run")
    if iso(newest_scheduled_success([push, host, cron])) != "2026-12-01T15:10:00Z":
        bad.append("guard 414: the newest clock-started success is the one timed")
    want("guard 414: 14:22 on its first day is inside the grace", scheduled_state(install, added414, None, t("2026-12-01T14:22:00Z")), "not_due_yet")
    want("guard 414: past the grace with pushes only", scheduled_state(install, added414, newest_scheduled_success([push, person]), t("2026-12-01T18:00:00Z")), "no_scheduled_success")
    want("guard 414: the host's dispatch is the scheduled run", scheduled_state(install, added414, newest_scheduled_success([host]), t("2026-12-01T18:00:00Z")), "ok")
    want("guard 414: GitHub's late cron is the scheduled run", scheduled_state(install, added414, newest_scheduled_success([cron]), t("2026-12-01T18:00:00Z")), "ok")
    want("guard 414: a day with no clock-started success after one", scheduled_state(install, added414, newest_scheduled_success([host]), t("2026-12-02T18:00:00Z")), "scheduled_success_late")
    if scheduled_state(install, added414, None, t("2026-12-01T18:00:00Z")).get("guard") != 414:
        bad.append("guard 414: its rows are marked as guard 414's")
    # --keep (2 Dec 2026, row 217): cross-rerun-intake's 1 Dec 07:40 slot, dropped by GitHub (last run 30 Nov 20:29).
    cross = "40 7 * * *"
    if iso(keep_due(cross, t("2026-11-30T20:29:41Z"), t("2026-12-01T18:00:00Z"))) != "2026-12-01T07:40:00Z":
        bad.append("keep: a slot with no run since it, 10 h past, is started")
    if keep_due(cross, t("2026-11-30T20:29:41Z"), t("2026-12-01T17:00:00Z")) is not None:
        bad.append("keep: inside the first 10 h GitHub's own late start is waited for")
    if keep_due(cross, t("2026-12-01T18:00:05Z"), t("2026-12-01T19:00:00Z")) is not None:
        bad.append("keep: a run since the slot (the keeper's own included) means nothing more is started")
    for label, text, want_how in [
        ("its own type", "on:\n  workflow_dispatch:\n  repository_dispatch:\n    types: [runtime-verdict]\n", ("repository_dispatch", "runtime-verdict")),
        ("a plain dispatch", "on:\n  schedule:\n    - cron: \"40 7 * * *\"\n  workflow_dispatch:\n  push:\n", ("workflow_dispatch", None)),
        ("an input it needs and a paid type", "on:\n  repository_dispatch:\n    types: [outside-check]\n  workflow_dispatch:\n    inputs:\n      repo:\n        required: true\n  schedule:\n", (None,)),
    ]:
        name = "runtime-verdict.yml" if "runtime-verdict" in text else "outside-seed.yml" if "outside-check" in text else "cross-rerun-intake.yml"
        got = keep_how(name, text)
        if got[:len(want_how)] != want_how:
            bad.append(f"keep how, {label}: got {got}")
    # Guard 455 (row 221): the streak line. The failing fixture first: a failed run with a full annotation.
    annotated = {"event": "schedule", "status": "completed", "conclusion": "failure", "created_at": "2026-12-02T00:11:24Z",
                 "annotations": [{"path": "skill-install.yml", "annotation_level": "failure", "title": "check skill-install",
                                  "message": "SKILLS.md line 14: aurora-skill names no pinned source (R24)"}]}
    ok = lambda at, ev="schedule": {"event": ev, "status": "completed", "conclusion": "success", "created_at": at}  # noqa: E731
    if not streak_line([ok("2026-12-01T05:27:00Z"), ok("2026-12-01T00:10:00Z"), annotated])[0] or not streak_line([annotated, ok("2026-12-01T05:27:00Z"), ok("2026-12-01T00:10:00Z")])[0]:
        bad.append("guard 455: a failed run with a full annotation keeps the streak line open")
    real = [annotated, {**annotated, "event": "repository_dispatch", "created_at": "2026-12-02T05:35:23Z"}, ok("2026-12-03T05:27:48Z"), ok("2026-12-03T05:35:24Z", "repository_dispatch")]
    still, line = streak_line(real)
    if not still or "2 of the newest 3" not in line:
        bad.append(f"guard 455: 3 Dec, two clock successes after the 2 Dec failure, is still open: {line}")
    if streak_line(real + [ok("2026-12-04T05:35:22Z", "repository_dispatch")])[0]:
        bad.append("guard 455: three clock successes in a row close the line (4 Dec 05:35)")
    if not streak_line(real + [ok("2026-12-04T05:35:22Z", "push"), {**ok("2026-12-04T06:00:00Z"), "status": "in_progress", "conclusion": None}])[0]:
        bad.append("guard 455: a push success or a run still in progress is no part of the streak")
    if not streak_line([ok("2026-12-04T05:35:22Z"), ok("2026-12-03T05:27:48Z"), {**annotated, "conclusion": "cancelled", "created_at": "2026-12-04T06:14:05Z"}])[0]:
        bad.append("guard 455: a cancelled scheduled run breaks the streak")
    total = 37
    for line in bad:
        print("FAIL:", line)
    print(f"workflow age self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if argv[:1] == ["--guard-414"]:
        return guard_414(argv[1:])
    if argv[:1] == ["--keep"]:
        return keep(argv[1:])
    if argv[:1] == ["--streak"]:
        return streak(argv[1:])
    if not argv:
        print(__doc__)
        return 2
    repo, folder = argv[0], argv[1] if len(argv) > 1 else ".github/workflows"
    now, rows, unread = dt.datetime.now(UTC), [], 0
    for path in sorted(glob.glob(os.path.join(folder, "*.yml"))):
        text = open(path, encoding="utf-8").read()
        crons = CRON.findall(text)
        name = os.path.basename(path)
        title = (NAME.search(text).group(1).strip("\"'") if NAME.search(text) else name)
        if not crons:
            try:
                last = newest_run(repo, name)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                unread += 1
                print(f"could not read {name}: {error}", file=sys.stderr)
                continue
            rows.append({"workflow": name, "name": title, **manual_state(title, False, bool(DISPATCHED.search(text)), last, now)})
            continue
        labelled = manual_state(title, True, False, None, now)
        if labelled:
            rows.append({"workflow": name, "name": title, **labelled})
        try:
            added, last = added_at(path), newest_run(repo, name)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            unread += 1
            print(f"could not read {name}: {error}", file=sys.stderr)
            continue
        if added is None:
            unread += 1
            print(f"could not date {name}", file=sys.stderr)
            continue
        rows += [{"workflow": name, **state_of(expr, added, last, now)} for expr in crons]
    print(json.dumps({"at": iso(now), "graceHours": GRACE.total_seconds() / 3600, "workflows": rows}, indent=2))
    late = [r for r in rows if r["state"] in PROBLEMS]
    for r in late:
        print(f"{r['workflow']}: {r['state']} (cron {r.get('cron')}, due {r.get('lastDue')}, last run {r.get('lastRun')})", file=sys.stderr)
    timed = [r for r in rows if "cron" in r]
    manual = [r["workflow"] for r in rows if r["state"] == "manual_only"]
    print(f"workflow age: {sum(1 for r in late if 'cron' in r)} late of {len(timed)} schedules; "
          f"{len(manual)} manual-only, never counted as observed ({', '.join(manual) or 'none'}); "
          f"{sum(1 for r in late if 'cron' not in r)} label problems", file=sys.stderr)
    return 2 if unread else 1 if late else 0


def guard_414(argv):
    """Guard 414: each SCHEDULED_WORK workflow has a successful clock-started run since its newest settled slot."""
    if not argv:
        print(__doc__)
        return 2
    repo, folder = argv[0], argv[1] if len(argv) > 1 else ".github/workflows"
    now, rows, unread = dt.datetime.now(UTC), [], 0
    for name in SCHEDULED_WORK:
        path = os.path.join(folder, name)
        try:
            crons = CRON.findall(open(path, encoding="utf-8").read())
            added, runs = added_at(path), scheduled_runs(repo, name)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            unread += 1
            print(f"could not read {name}: {error}", file=sys.stderr)
            continue
        if not crons or added is None:
            unread += 1
            print(f"{name}: no schedule, or no date it was added", file=sys.stderr)
            continue
        rows += [{"workflow": name, **scheduled_state(expr, added, newest_scheduled_success(runs), now)} for expr in crons]
    print(json.dumps({"at": iso(now), "guard": 414, "graceHours": GRACE.total_seconds() / 3600, "counts": list(SCHEDULED_EVENTS), "workflows": rows}, indent=2))
    late = [r for r in rows if r["state"] in GUARD_414_PROBLEMS]
    for r in late:
        print(f"guard 414 repair: {r['workflow']}: {r['state']} (cron {r['cron']}, due {r['lastDue']}, last scheduled success {r['lastScheduledSuccess']})", file=sys.stderr)
    print(f"guard 414: {len(late)} of {len(rows)} schedules without a successful scheduled run since their newest settled slot", file=sys.stderr)
    return 2 if unread else 1 if late else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
