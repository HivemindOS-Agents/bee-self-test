#!/usr/bin/env python3
"""B-23r round 2 (29 Nov 2026): every recorded run of a task set scored again once the task set is reviewed.

The agents service reviews a task set by itself (its reviewer agent, then the host copies the passing review into
lift/<skill>/tasks.json) and dispatches `lift-rescore`; a push that changes a tasks.json starts it too. For each task
set whose review counts (lift_run.review_problem), each run in lift/<skill>/runs/ that reads `unreviewed`, on the same
tasksetSha256 and skill as today, with no rescore beside it, is given its lift block again from its own results
(lift_run.rescore_run: no model is called) and written beside it as <run>.rescored.json, then checked as skill-lift's
own CI checks a block (lift_block_problems). A run that cannot be rescored is named with why; nothing is overwritten.

    python3 scripts/lift_rescore.py --plan                       # what is due, JSON, no writes
    python3 scripts/lift_rescore.py --skill tx-explain --skill-file SKILL.md   # write the rescores for one skill
Exit 0: done or nothing due. 1: a rescore was refused or its block has a problem. 2: bad input.
"""
import argparse
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import lift_run as lr  # noqa: E402
import runtime_verdict  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
SUFFIX = ".rescored.json"


def due_runs(skill_dir):
    """(task set, [run paths due]) for one lift/<skill>/ folder; [] when the review does not count yet."""
    skill_dir = pathlib.Path(skill_dir)
    ts = lr.load_json(skill_dir / "tasks.json")
    if lr.review_problem(ts):
        return ts, []
    due = []
    for path in sorted((skill_dir / "runs").glob("*.json")):
        if path.name.endswith(SUFFIX) or path.with_name(path.stem + SUFFIX).exists():
            continue
        try:
            lift = (lr.load_json(path).get("lift") or {})
        except (OSError, ValueError):
            continue
        if lift.get("state") == "unreviewed" and lift.get("tasksetSha256") == ts.get("tasksetSha256"):
            due.append(path)
    return ts, due


def plan(root=ROOT):
    out = []
    for tasks in sorted((pathlib.Path(root) / "lift").glob("*/tasks.json")):
        ts, due = due_runs(tasks.parent)
        out.append({"skill": tasks.parent.name, "review": lr.review_problem(ts) or "counts",
                    "skillUrl": ts.get("skillUrl"), "due": [str(p.relative_to(root)) for p in due]})
    return out


def rescore_skill(skill_dir, skill_bytes, root=ROOT):
    """Writes each due run's rescore. Returns (written paths, [(run, why)] refused)."""
    ts, due = due_runs(skill_dir)
    skill_sha = lr.sha256_bytes(skill_bytes)
    written, refused = [], []
    for path in due:
        try:
            source = str(path.resolve().relative_to(pathlib.Path(root).resolve()))
        except ValueError:
            source = str(path)
        out, why = lr.rescore_run(lr.load_json(path), ts, skill_sha, source)
        if why:
            refused.append((source, why))
            continue
        problems = lr.lift_block_problems(out["lift"], skill_sha, ts)
        if problems:
            refused.append((source, "; ".join(problems)))
            continue
        # Row 179 (guard 396): a rescore grades the run's own stored results again in Python: it needs what the task
        # set's author asked for (tasks.json runtime_required) and Python 3, and ran on this interpreter.
        asked = (lr.load_json(skill_dir / "tasks.json") or {}).get("runtime_required") if (skill_dir / "tasks.json").exists() else None
        out = runtime_verdict.stamp(out, runtime_verdict.union(asked, "python-3"), runtime_verdict.python_now())
        target = path.with_name(path.stem + SUFFIX)
        with open(target, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
            f.write("\n")
        written.append(target)
    return written, refused


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--plan", action="store_true")
    p.add_argument("--skill")
    p.add_argument("--skill-file")
    a = p.parse_args(argv)
    if a.plan:
        print(json.dumps(plan(), indent=1))
        return 0
    if not a.skill or not a.skill_file or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,60}", a.skill):
        p.error("--skill <slug> and --skill-file are needed (or --plan)")
    skill_dir = ROOT / "lift" / a.skill
    if not (skill_dir / "tasks.json").exists():
        print(f"No task set for {a.skill}.")
        return 2
    written, refused = rescore_skill(skill_dir, open(a.skill_file, "rb").read())
    for w in written:
        rec = lr.load_json(w)
        print(f"rescored {w.relative_to(ROOT)}: state {rec['lift']['state']}, lift {rec['lift']['lift']}, reviewed by {rec['lift']['reviewedBy']}")
    for run, why in refused:
        print(f"REFUSED {run}: {why}")
    if not written and not refused:
        print(f"Nothing due for {a.skill}.")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
