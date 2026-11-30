#!/usr/bin/env python3
"""Guard 280 (dev update 2026-11-27 row 116): a labelled HiveOS Evidence Lab eval is committed before it runs, graded
mechanically, and published with what it spent; a check that was not run is never stored as passed.

For a re-run (rescores/<repo>/<bundle>.json) the eval set is the tool's self-test file, and its seal is the proof
bundle, written before any re-run: the file's sha256 at a pinned commit (`set_sha256`) and the bundle's own time
(`sealed_at`). The self-test files are public in the agents' repositories, so a time-lock (a future drand round) would
hide nothing; the hash commitment is the seal. rescore.yml writes, from 29 Nov 2026 on, and the guard holds from 2026-11-30:
  set_sha256, sealed_at, grader ("exit code and count"), judge ("none"), ran (false for UNABLE), spend {usd, basis}.
A record dated 2026-11-30 or later fails when it:
  - has no 64-hex set_sha256, or no sealed_at strictly before its own `at`;
  - is REPRODUCED with a judge other than "none", or a grader that is not mechanical (exit code and count, exact,
    tolerance): a model can never mark a result checked;
  - has no spend (a number of USD, with its basis);
  - is REPRODUCED or DIFFERENT with ran false (a check that was not run is stored as not made, never as passed).
Older records are reported, never failed. Skill-lift runs (lift/<skill>/runs/*.json) are read the same way: from
2026-11-30 a run needs its tasksetSha256 and spentUsd, and one that used judge calls carries no lift. Guard 326 (30 Nov
2026 dev update, section 83): from 2026-12-01 a complete run needs its input-swap run (lift_run.py's `inputSwap`,
finished), a block that says "discriminates" needs a swapped score below 4/5 of the real one, and one within 20% says
"not a test of this skill"; a run that carries `checked: true` needs both a complete lift and a discriminating swap.

  eval_seal.py --check PATH...   PATH is a folder (read recursively for *.json) or a file; exit 1 on a failure
  eval_seal.py --self-test       fixtures/eval-seal/<case>.json, each with "want": "pass" | "fail" | "report"

Reads files only."""
import json, pathlib, re, sys

# The first full day after rescore.yml writes the seal (landed 29 Nov 2026; records of that day may predate it).
FROM = "2026-11-30"
# Guard 326's first day: lift_run.py runs the input swap from this commit on; earlier runs are reported, never failed.
SWAP_FROM = "2026-12-01"
MECHANICAL = {"exit code and count", "exact", "tolerance"}
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def problems(rec):
    """(dated, [what is wrong]) for one record; dated is False when it is older than the rule."""
    if rec.get("kind") == "claim-rescore":
        at = str(rec.get("at") or "")
        out = []
        if not re.fullmatch(r"[0-9a-f]{64}", str(rec.get("set_sha256") or "")):
            out.append("no pre-run hash of the eval set (set_sha256)")
        sealed = str(rec.get("sealed_at") or "")
        if not (ISO.match(sealed) and ISO.match(at) and sealed < at):
            out.append("no seal dated before the run (sealed_at)")
        if rec.get("result") == "REPRODUCED" and (rec.get("judge") != "none" or rec.get("grader") not in MECHANICAL):
            out.append("a REPRODUCED not graded mechanically (judge none, grader exit code and count, exact or tolerance)")
        spend = rec.get("spend")
        if not (isinstance(spend, dict) and isinstance(spend.get("usd"), (int, float)) and spend["usd"] >= 0 and spend.get("basis")):
            out.append("no spend published")
        if rec.get("ran") is not True and rec.get("result") in ("REPRODUCED", "DIFFERENT"):
            out.append("a result stored for a check that was not run")
        return at[:10] >= FROM, out
    lift = rec.get("lift") if isinstance(rec.get("lift"), dict) else None
    if lift is not None:
        at = str(lift.get("runAt") or "")
        out = []
        if not re.fullmatch(r"[0-9a-f]{64}", str(lift.get("tasksetSha256") or "")):
            out.append("no task set hash (tasksetSha256)")
        if not isinstance(rec.get("spentUsd"), (int, float)):
            out.append("no spend published (spentUsd)")
        if int(rec.get("judgeCalls") or 0) > 0 and lift.get("lift") is not None:
            out.append("a lift that used a model judge")
        swap = lift.get("inputSwap") if isinstance(lift.get("inputSwap"), dict) else {}
        state = swap.get("state")
        s, r = (swap.get("swap") or {}).get("passed"), (swap.get("real") or {}).get("passed")
        close = isinstance(s, int) and isinstance(r, int) and s * 5 >= r * 4
        if at[:10] >= SWAP_FROM:
            if lift.get("state") == "complete" and state not in ("discriminates", "not-a-test"):
                out.append("a complete run with no finished input-swap run (guard 326)")
            if state == "discriminates" and (not isinstance(s, int) or not isinstance(r, int) or close):
                out.append("an input swap within 20% of the real score marked discriminates (guard 326)")
            if state == "not-a-test" and swap.get("label") != "not a test of this skill":
                out.append('an input swap within 20% not labelled "not a test of this skill" (guard 326)')
        if (rec.get("checked") is True or lift.get("checked") is True) and not (lift.get("state") == "complete" and lift.get("lift") is not None and state == "discriminates" and not close):
            out.append("a checked lift line without a complete run whose input swap discriminates (guard 326)")
        return at[:10] >= FROM, out
    return None, []


def check(paths):
    failed = reported = read = 0
    for p in paths:
        p = pathlib.Path(p)
        files = sorted(p.rglob("*.json")) if p.is_dir() else [p]
        for f in files:
            try:
                rec = json.loads(f.read_text())
            except (OSError, ValueError):
                continue
            dated, out = problems(rec) if isinstance(rec, dict) else (None, [])
            if dated is None:
                continue
            read += 1
            for why in out:
                if dated:
                    failed += 1
                    print(f"FAIL {f}: {why}")
                else:
                    reported += 1
    print(f"eval_seal: {read} records read, {failed} failures (dated {FROM} or later), {reported} gaps in older records reported")
    return 1 if failed else 0


def self_test():
    base = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "eval-seal"
    bad = n = 0
    for f in sorted(base.glob("*.json")):
        n += 1
        case = json.loads(f.read_text())
        dated, out = problems(case["record"])
        got = "pass" if not out else ("fail" if dated else "report")
        if got != case["want"]:
            bad += 1
            print(f"FAIL {f.name}: {got}, want {case['want']} ({out})")
    print(f"eval_seal self-test: {n - bad} of {n}")
    return 1 if bad or not n else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:2] == ["--check"] and len(sys.argv) > 2:
        sys.exit(check(sys.argv[2:]))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
