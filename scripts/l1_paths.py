#!/usr/bin/env python3
"""Where an agent's L1 audit file may live (3 Dec 2026 add-on, Part 4 ID 15).

The add-on's default: the L1 audit is one file per agent per day at bee-scouts/watch/audit/<agent>/<day>.json, and the
Evidence Lab lint fails on any other path. Until 5 Dec 2026 the host wrote it into each agent's own repository at
evidence-lab/l1/<day>.json and kept it out of bee-scouts/watch/audit/ (25 Nov question 88's default, the host's guard
117); the add-on reverses that, and moving the writer is the agents service's change. This lint is the runner's half:

  - every file under bee-scouts/watch/audit/ is <agent number>/<YYYY-MM-DD>.json and is an L1 file for that agent and day;
  - no L1 file (a JSON object with `agent`, `day` and `work_log`) sits anywhere else in bee-scouts or in an agent's tree,
    but for the files written before the move: the agents service moved its writer to bee-scouts on 5 Dec 2026 and left
    the earlier drafts where they were (not moved; the Lab still reads a day there when bee-scouts has none). An
    agent's evidence-lab/l1/<day>.json is allowed when its day is before both MOVE_BY and that agent's first file under
    bee-scouts/watch/audit/<agent>/; any later one fails. The host's own copy of the rule is the agents service's
    evidence-lab-l1.ts (guard 117) and core evidence-lab-read.ts in the hivemind-os repository.

  l1_paths.py BEE_SCOUTS_DIR [AGENT_TREE...]    exit 1 on a misplaced or misnamed file
  l1_paths.py --self-test

Reads files only; runs nothing."""
import json, os, pathlib, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chains  # noqa: E402

AUDIT = pathlib.Path("watch") / "audit"
NAME = re.compile(r"^(\d{1,6})/(\d{4}-\d{2}-\d{2})\.json$")
AGENT_ID = re.compile(r"/(\d{1,6})$")
LEGACY = re.compile(r"^evidence-lab/l1/(\d{4}-\d{2}-\d{2})\.json$")
# The first day no L1 draft may be written to an agent's own repository, whatever bee-scouts holds: the writer moved on
# 5 Dec 2026 and its release was due by 7 Dec. A later release leaves its last old-path days failing here, as it should.
MOVE_BY = "2026-12-08"


def l1_shaped(path):
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return doc if isinstance(doc, dict) and {"agent", "day", "work_log"} <= set(doc) else None


def problems(scouts, trees=()):
    scouts = pathlib.Path(scouts)
    bad = []
    audit = scouts / AUDIT
    for p in sorted(audit.rglob("*")) if audit.is_dir() else []:
        if p.is_dir():
            continue
        rel = p.relative_to(audit).as_posix()
        m = NAME.match(rel)
        doc = l1_shaped(p)
        if not m:
            bad.append(f"bee-scouts/{AUDIT.as_posix()}/{rel}: not <agent>/<YYYY-MM-DD>.json")
        elif doc is None:
            bad.append(f"bee-scouts/{AUDIT.as_posix()}/{rel}: not an L1 file (agent, day and work_log)")
        else:
            agent = AGENT_ID.search(str(doc.get("agent") or ""))
            if doc.get("day") != m.group(2) or not agent or agent.group(1) != m.group(1):
                bad.append(f"bee-scouts/{AUDIT.as_posix()}/{rel}: its agent or day is not the one its path names")
    first = {}
    for p in sorted(audit.rglob("*.json")) if audit.is_dir() else []:
        m = NAME.match(p.relative_to(audit).as_posix())
        if m:
            first[m.group(1)] = min(first.get(m.group(1), m.group(2)), m.group(2))
    for root, label in [(scouts, "bee-scouts")] + [(pathlib.Path(t), pathlib.Path(t).name) for t in trees]:
        for p in sorted(root.rglob("*.json")):
            rel = p.relative_to(root)
            if ".git" in rel.parts or (root == scouts and rel.parts[:2] == AUDIT.parts):
                continue
            doc = l1_shaped(p)
            if doc is None:
                continue
            legacy = LEGACY.match(rel.as_posix()) if root != scouts else None
            agent = AGENT_ID.search(str(doc.get("agent") or ""))
            if legacy and agent and doc.get("day") == legacy.group(1) and legacy.group(1) < min(MOVE_BY, first.get(agent.group(1), MOVE_BY)):
                continue
            bad.append(f"{label}/{rel.as_posix()}: an L1 audit file outside bee-scouts/{AUDIT.as_posix()}/<agent>/<day>.json")
    return bad


def self_test():
    import shutil, tempfile
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    l1 = lambda n, day: json.dumps({"day": day, "agent": f"{chains.caip2(chains.BASE)}/erc721:0x3a21403499e05dd5109bf5ad708b790bf436300d/{n}", "work_log": {}})
    d = pathlib.Path(tempfile.mkdtemp(prefix="l1-paths-"))
    try:
        scouts, tree = d / "bee-scouts", d / "hivepunk-547"
        (scouts / "watch" / "audit" / "547").mkdir(parents=True)
        (scouts / "watch" / "audit" / "547" / "2026-12-05.json").write_text(l1(547, "2026-12-05"))
        (scouts / "watch" / "2026-12-05.jsonl").write_text("{}\n")
        tree.mkdir()
        ok(problems(scouts, [tree]) == [], f"the add-on's path holds: {problems(scouts, [tree])}")
        (tree / "evidence-lab" / "l1").mkdir(parents=True)
        (tree / "evidence-lab" / "l1" / "2026-12-05.json").write_text(l1(547, "2026-12-05"))
        ok(problems(scouts, [tree]) == ["hivepunk-547/evidence-lab/l1/2026-12-05.json: an L1 audit file outside bee-scouts/watch/audit/<agent>/<day>.json"],
           f"the old path in an agent's repository fails: {problems(scouts, [tree])}")
        shutil.rmtree(tree / "evidence-lab")
        (scouts / "watch" / "audit" / "547" / "2026-12-06.json").write_text(l1(547, "2026-12-05"))
        ok(any("not the one its path names" in b for b in problems(scouts, [tree])), "a file whose day is not its path's fails")
        (scouts / "watch" / "audit" / "547" / "2026-12-06.json").unlink()
        (scouts / "watch" / "audit" / "547" / "today.json").write_text(l1(547, "2026-12-05"))
        ok(any("not <agent>/<YYYY-MM-DD>.json" in b for b in problems(scouts, [tree])), "a misnamed file fails")
        (scouts / "watch" / "audit" / "547" / "today.json").unlink()
        (scouts / "evidence-lab").mkdir()
        (scouts / "evidence-lab" / "547-2026-12-05.json").write_text(l1(547, "2026-12-05"))
        ok(any(b.startswith("bee-scouts/evidence-lab/547-2026-12-05.json: an L1 audit file outside") for b in problems(scouts, [tree])), "an L1 file elsewhere in bee-scouts fails")
        shutil.rmtree(scouts / "evidence-lab")
        # 5 Dec 2026: the files written before the move stay where they were (they are not moved). A day before the
        # agent's first audit file in bee-scouts, and before MOVE_BY, is allowed at the old path; nothing after it.
        (tree / "evidence-lab" / "l1").mkdir(parents=True)
        (tree / "evidence-lab" / "l1" / "2026-12-04.json").write_text(l1(547, "2026-12-04"))
        ok(problems(scouts, [tree]) == [], f"547's 4 Dec draft, from before its first audit file (5 Dec), stays readable: {problems(scouts, [tree])}")
        other = d / "hivepunk-632"
        (other / "evidence-lab" / "l1").mkdir(parents=True)
        (other / "evidence-lab" / "l1" / "2026-12-07.json").write_text(l1(632, "2026-12-07"))
        ok(problems(scouts, [tree, other]) == [], f"632 has no audit file yet: a day before {MOVE_BY} is allowed: {problems(scouts, [tree, other])}")
        (other / "evidence-lab" / "l1" / f"{MOVE_BY}.json").write_text(l1(632, MOVE_BY))
        ok(problems(scouts, [tree, other]) == [f"hivepunk-632/evidence-lab/l1/{MOVE_BY}.json: an L1 audit file outside bee-scouts/watch/audit/<agent>/<day>.json"],
           f"from {MOVE_BY} the old path fails whatever bee-scouts holds: {problems(scouts, [tree, other])}")
        (tree / "evidence-lab" / "l1" / "old-2026-12-04.json").write_text(l1(547, "2026-12-04"))
        ok(any(b.startswith("hivepunk-547/evidence-lab/l1/old-2026-12-04.json") for b in problems(scouts, [tree])), "only evidence-lab/l1/<day>.json of its own day is the old path")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    for b in bad:
        print("FAIL", b)
    print(f"l1_paths self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if not argv or not pathlib.Path(argv[0]).is_dir():
        print(__doc__, file=sys.stderr)
        return 2
    bad = problems(argv[0], argv[1:])
    for b in bad[:60]:
        print("FAIL", b)
    print(f"l1 paths: {len(bad)} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
