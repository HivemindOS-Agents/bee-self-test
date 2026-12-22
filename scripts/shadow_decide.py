#!/usr/bin/env python3
"""The decide-by day of a shadow check, from its own numbers (4 Dec 2026 leftover rows B-05r2, B-38r and B-08r1).

A check in shadow.json reports its exit 1 until its decideBy; on that date the host records enforce, extend (once, with a
reason) or retired (scripts/live_gate.py, scripts/rule_lifecycle.py). The rows say how to choose: enforce when the last
six runs exit 0, otherwise extend once. This reads those runs instead of a person counting them.

It reads the last completed runs of .github/workflows/host-checks.yml, newest first, and in each run's log the line
live_gate.py writes for the check:

    live gate: <check id>: exit <n> (recorded; the last step decides from shadow.json)

A run whose log has no such line (the step did not run: a cancelled run, a job that stopped earlier) is skipped, and
at most 30 runs are looked at. Then:

  ENFORCE              all N runs read, each exit 0
  EXTEND               any of them exit 1 or more (named), or fewer than N runs could be read, or a log could not be
                       read: never ENFORCE on missing numbers (fail closed). The new decideBy is --days on (7 by default,
                       at most 14, as rule_lifecycle.py's window)
  the set outcome      EXTEND was due, but an extend is already recorded: a check is extended once only, so it comes to
                       what its lifecycle's atDeadline chose in advance (G-19, 22 Dec 2026): ENFORCE, or DROP
  DECIDE BY HAND       the same with no atDeadline: the host chooses enforce or retired itself, with a reason
  ALREADY DECIDED      shadow.json already records enforce or retired for it

    python3 scripts/shadow_decide.py "B-05r1 health_lessons"                  # what it would decide today
    python3 scripts/shadow_decide.py "B-05r1 health_lessons" --runs 6 --today 2026-12-08 --record
    python3 scripts/shadow_decide.py "B-05r1 health_lessons" --event schedule # the daily 06:40 runs only
    python3 scripts/shadow_decide.py --self-test                              # fixture logs only, no network

--record writes the decision into shadow.json (decision, at, by, reason with the run ids; an extend also its decideBy)
and refuses before the check's decideBy (or an earlier extend's): a check is never decided early. DROP and DECIDE BY
HAND are never recorded by this script: a dropped check's step is removed, and retired recorded, in one commit. Runs are read with the GitHub CLI (`gh run list` and `gh run view --log`), so GH_TOKEN
or a signed-in gh is needed; the repository is public. Exit 0 when it printed a decision, 2 when it could not (an
unknown check id, an unreadable shadow.json, no gh), 3 when --record refused.
"""
import datetime
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from live_gate import DEADLINE_OUTCOMES  # noqa: E402
SHADOW = os.path.join(HERE, "..", "shadow.json")
REPO = "HivemindOS-Agents/bee-self-test"
WORKFLOW = "host-checks.yml"
RUNS = 6
LOOK_BACK = 30
DAYS = 7
MAX_DAYS = 14


def day(text):
    return datetime.date.fromisoformat(str(text)[:10])


def exit_in_log(check, log):
    """The last exit live_gate.py recorded for CHECK in one run's log, or None when the step did not run."""
    found = None
    for m in re.finditer(r"live gate: (.+?): exit (-?\d+) \(recorded", log or ""):
        if m.group(1) == check:
            found = int(m.group(2))
    return found


EVENT = None


def gh_runs(limit):
    """[(run id, created at)] of the completed host-checks runs, newest first (only one trigger's with --event)."""
    out = subprocess.run(["gh", "run", "list", "--repo", REPO, "--workflow", WORKFLOW, "--status", "completed", "-L", str(limit),
                          *(["--event", EVENT] if EVENT else []), "--json", "databaseId,createdAt"], capture_output=True, text=True, timeout=120)
    if out.returncode:
        raise OSError(out.stderr.strip()[:300] or "gh run list failed")
    return [(str(r["databaseId"]), r["createdAt"]) for r in json.loads(out.stdout)]


def gh_log(run_id):
    out = subprocess.run(["gh", "run", "view", run_id, "--repo", REPO, "--log"], capture_output=True, text=True, timeout=300)
    return out.stdout if out.returncode == 0 else None


def read_runs(check, runs_wanted, list_runs=gh_runs, log_of=gh_log):
    """(read, unread): read is [(run id, created at, exit)] newest first, at most runs_wanted; unread names logs that
    could not be read."""
    read, unread = [], []
    for run_id, at in list_runs(LOOK_BACK):
        if len(read) >= runs_wanted:
            break
        log = log_of(run_id)
        if log is None:
            unread.append(run_id)
            continue
        code = exit_in_log(check, log)
        if code is not None:
            read.append((run_id, at, code))
    return read, unread


def decide(entry, read, unread, runs_wanted, today, days=DAYS):
    """{decision, reason, decideBy?} from the runs read and the check's own entry."""
    decisions = entry.get("decisions") or []
    final = [d for d in decisions if d.get("decision") in ("enforce", "retired")]
    if final:
        return {"decision": "ALREADY DECIDED", "reason": f"shadow.json records {final[-1]['decision']} on {final[-1].get('at')}"}
    runs = ", ".join(f"{r} exit {c}" for r, _, c in read) or "none"
    if len(read) >= runs_wanted and not unread and all(c == 0 for _, _, c in read):
        return {"decision": "ENFORCE", "reason": f"the last {runs_wanted} host-checks runs that ran it exit 0 ({runs})"}
    if len(read) < runs_wanted or unread:
        why = (f"only {len(read)} of {runs_wanted} runs read" if len(read) < runs_wanted else f"{len(read)} runs read")
        why += (f"; the log of run {', '.join(unread)} could not be read, so the last {runs_wanted} runs are not all known" if unread else "") + f" ({runs})"
    else:
        bad = [f"{r} exit {c}" for r, _, c in read if c != 0]
        why = f"{len(bad)} of the last {runs_wanted} runs did not exit 0: {', '.join(bad)}"
    if any(d.get("decision") == "extend" for d in decisions):
        chosen = (entry.get("lifecycle") or {}).get("atDeadline")
        if chosen in DEADLINE_OUTCOMES:
            return {"decision": chosen.upper(), "reason": f"{entry.get('id')}: {why}; it was extended once already, so it comes to the outcome chosen in advance (atDeadline {chosen})"}
        return {"decision": "DECIDE BY HAND", "reason": why + "; it was extended once already, so the host records enforce or retired itself, with a reason"}
    by = today + datetime.timedelta(days=max(1, min(days, MAX_DAYS)))
    return {"decision": "EXTEND", "reason": why, "decideBy": str(by)}


def due_date(entry):
    extends = [d for d in entry.get("decisions") or [] if d.get("decision") == "extend" and d.get("decideBy")]
    return day(extends[-1]["decideBy"] if extends else (entry.get("lifecycle") or {})["decideBy"])


def record(shadow, check, verdict, today):
    """The shadow document with VERDICT recorded on CHECK. Raises ValueError when it may not be recorded."""
    entry = next((c for c in shadow.get("checks") or [] if c.get("id") == check), None)
    if entry is None:
        raise ValueError(f"no check {check!r} in shadow.json")
    if verdict["decision"] not in ("ENFORCE", "EXTEND"):
        raise ValueError(f"{verdict['decision']} is not recorded by this script")
    due = due_date(entry)
    if today < due:
        raise ValueError(f"its decide-by date is {due}; a check is never decided before it (today {today})")
    row = {"decision": verdict["decision"].lower(), "at": str(today), "by": "shadow_decide.py", "reason": verdict["reason"]}
    if verdict["decision"] == "EXTEND":
        row["decideBy"] = verdict["decideBy"]
    entry.setdefault("decisions", []).append(row)
    return shadow


SELF_TEST_CASES = 13


def self_test():
    bad = []
    line = lambda check, code: f"fixtures\tLive\t2026-12-04T20:17:58Z live gate: {check}: exit {code} (recorded; the last step decides from shadow.json)\n"
    c = "B-05r1 health_lessons"
    if exit_in_log(c, line(c, 0) + line("B-05r1 health_lessons extra", 1)) != 0:
        bad.append("another check's line is not this check's")
    if exit_in_log(c, "nothing here\n") is not None:
        bad.append("a log with no line is a run that did not run it")
    entry = {"id": c, "lifecycle": {"stage": "report-only", "since": "2026-12-01", "decideBy": "2026-12-08"}, "decisions": []}
    today = day("2026-12-08")
    logs = {str(i): line(c, 0) for i in range(1, 9)}
    logs["3"] = "cancelled before the step\n"
    runs = lambda n: [(str(i), f"2026-12-0{i}") for i in range(1, 9)]
    read, unread = read_runs(c, 6, runs, logs.get)
    if [r for r, _, _ in read] != ["1", "2", "4", "5", "6", "7"] or unread:
        bad.append(f"a run that did not run the step is skipped, six read: {read} {unread}")
    v = decide(entry, read, unread, 6, today)
    if v["decision"] != "ENFORCE":
        bad.append(f"six exit 0 is ENFORCE: {v}")
    logs["5"] = line(c, 1)
    read, unread = read_runs(c, 6, runs, logs.get)
    v = decide(entry, read, unread, 6, today)
    if v["decision"] != "EXTEND" or "5 exit 1" not in v["reason"] or v["decideBy"] != "2026-12-15":
        bad.append(f"one exit 1 is EXTEND, named, a week on: {v}")
    logs["5"] = None
    read, unread = read_runs(c, 6, runs, logs.get)
    v = decide(entry, read, unread, 6, today)
    if v["decision"] != "EXTEND" or "the log of run 5 could not be read" not in v["reason"]:
        bad.append(f"an unread log is never ENFORCE: {v}")
    v = decide(entry, [("1", "x", 0)] * 4, [], 6, today)
    if v["decision"] != "EXTEND" or "only 4 of 6" not in v["reason"]:
        bad.append(f"fewer than six runs is never ENFORCE: {v}")
    once = {**entry, "decisions": [{"decision": "extend", "at": "2026-12-08", "decideBy": "2026-12-15", "reason": "r"}]}
    if decide(once, [("1", "x", 1)] * 6, [], 6, today)["decision"] != "DECIDE BY HAND":
        bad.append("a second extend is never automatic")
    for chosen in ("enforce", "drop"):
        got = decide({**once, "lifecycle": {**once["lifecycle"], "atDeadline": chosen}}, [("1", "x", 1)] * 6, [], 6, today)
        if got["decision"] != chosen.upper() or f"atDeadline {chosen}" not in got["reason"]:
            bad.append(f"G-19: past its one extend a check comes to {chosen}, as chosen in advance: {got}")
    if decide({**entry, "decisions": [{"decision": "enforce", "at": "2026-12-04"}]}, [], [], 6, today)["decision"] != "ALREADY DECIDED":
        bad.append("an enforced check is already decided")
    shadow = {"checks": [json.loads(json.dumps(entry))]}
    try:
        record(shadow, c, {"decision": "ENFORCE", "reason": "r"}, day("2026-12-07"))
        bad.append("--record before its decide-by date must refuse")
    except ValueError:
        pass
    record(shadow, c, {"decision": "EXTEND", "reason": "r", "decideBy": "2026-12-15"}, today)
    got = shadow["checks"][0]["decisions"]
    if got != [{"decision": "extend", "at": "2026-12-08", "by": "shadow_decide.py", "reason": "r", "decideBy": "2026-12-15"}]:
        bad.append(f"an extend is recorded with its new date: {got}")
    try:
        record({"checks": [once]}, c, {"decision": "ENFORCE", "reason": "r"}, day("2026-12-14"))
        bad.append("--record before an extend's date must refuse")
    except ValueError:
        pass
    for b in bad:
        print("FAIL:", b)
    print(f"shadow_decide self-test: {SELF_TEST_CASES - len(bad)} of {SELF_TEST_CASES} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if not argv or argv[0].startswith("--"):
        print(__doc__)
        return 2
    check, rest = argv[0], argv[1:]
    runs_wanted, today, write, days = RUNS, datetime.datetime.now(datetime.timezone.utc).date(), False, DAYS
    while rest:
        if rest[0] == "--runs" and len(rest) > 1:
            runs_wanted, rest = max(1, int(rest[1])), rest[2:]
        elif rest[0] == "--today" and len(rest) > 1:
            today, rest = day(rest[1]), rest[2:]
        elif rest[0] == "--days" and len(rest) > 1:
            days, rest = int(rest[1]), rest[2:]
        elif rest[0] == "--event" and len(rest) > 1:
            global EVENT
            EVENT, rest = rest[1], rest[2:]
        elif rest[0] == "--record":
            write, rest = True, rest[1:]
        else:
            print(__doc__)
            return 2
    try:
        shadow = json.load(open(SHADOW, encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"STOP: shadow.json could not be read: {error}")
        return 2
    entry = next((c for c in shadow.get("checks") or [] if c.get("id") == check), None)
    if entry is None:
        print(f"STOP: no check {check!r} in shadow.json")
        return 2
    try:
        read, unread = read_runs(check, runs_wanted)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"STOP: the host-checks runs could not be listed: {error}")
        return 2
    for run_id, at, code in read:
        print(f"run {run_id}  {at}  exit {code}")
    for run_id in unread:
        print(f"run {run_id}  log not read")
    verdict = decide(entry, read, unread, runs_wanted, today, days)
    print(f"{check}: {verdict['decision']}: {verdict['reason']}" + (f" (new decideBy {verdict['decideBy']})" if verdict.get("decideBy") else ""))
    print(f"decideBy in shadow.json: {due_date(entry)}; today {today}")
    if write:
        try:
            record(shadow, check, verdict, today)
        except ValueError as error:
            print(f"not recorded: {error}")
            return 3
        with open(SHADOW, "w", encoding="utf-8") as out:
            out.write(json.dumps(shadow, indent=2, ensure_ascii=False) + "\n")
        print("recorded in shadow.json: commit it")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
