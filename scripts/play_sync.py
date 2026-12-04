#!/usr/bin/env python3
"""HB-100 (25 Nov 2026 update rows 56, 57, 64 and 65; Elnan's 4 Dec 2026 leftover rows): plays, repairs and pauses
agree. Three detectors over each agent's public health file (bee-scouts health/<n>.json), run in the daily host check:

  rested-newer-package   a play rested while a package newer than the rest is ready (its health file's publishable
                         tools, read after the rest began). Only a repeated topic stem may rest (row 56); a rest that
                         names a topic is judged against packages of another stem, one that names none against any.
  repair-unoffered-play  an open step repair (not released, removed, parked, skipped by policy or suspended) whose play
                         is not offered: it can only close on a done step of that play (row 57), so it waits on nothing.
                         Its line says when it also holds the agent's health at "repairing".
  paid-offered-paused    a play offered while the agent is paused for funding (funding.state needs_funding): every play
                         waits while it needs funding (row 64, guard 198); a paid play (labels.PAID_PLAYS) is named so.

Read-only and keyless. Nothing here waits for engagement: no like, download or follower count is read.

    python3 scripts/play_sync.py --self-test                 # each detector fires on its fixture, the clean one passes
    python3 scripts/play_sync.py --health-dir DIR            # every <n>.json in DIR (a bee-scouts health/ checkout)

Exit 0: nothing found. 1: a finding. 2: no health file could be read (zero is not clean).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labels  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "fixtures", "play-sync")
CLOSED = ("RELEASED", "REMOVED", "CLOSED", "PARKED", "SKIPPED_POLICY")


def topic_stem(name):
    """A tool id or dataset name with dates and versions taken off (25 Nov update, question 85)."""
    s = str(name or "").lower().rsplit("/", 1)[-1]
    s = re.sub(r"\d{4}-\d{2}-\d{2}", "", s)
    s = re.sub(r"[-_]?v?\d+(\.\d+)*\b", "", s)
    return re.sub(r"[-_]+", "-", s).strip("-")


def play_of(repair):
    kind = str(repair.get("kind") or "")
    if kind.startswith("step:"):
        return kind[5:]
    m = re.match(r"^rp-\d+-s-(.+)$", str(repair.get("id") or ""))
    return m.group(1) if m else None


def detect(health):
    """The findings in one health file: [{agent, detector, subject, line}]."""
    agent = str(health.get("agent") or "?")
    plays = health.get("plays") or {}
    packages = [p for p in ((health.get("publishable") or {}).get("tools") or []) if isinstance(p, str)]
    out = []
    for name, play in sorted(plays.items()):
        if (play or {}).get("state") != "rested":
            continue
        topic = (play or {}).get("topic")
        newer = [p for p in packages if not topic or topic_stem(p) != topic_stem(topic)]
        if newer:
            out.append({"agent": agent, "detector": "rested-newer-package", "subject": name,
                        "line": f"{name} is rested ({str(play.get('reason') or 'no reason')[:90]}) while {len(newer)} newer package(s) are ready: {', '.join(newer[:3])}"})
    holding = set(health.get("reasons") or [])
    for repair in health.get("repairs") or []:
        if repair.get("state") in CLOSED or repair.get("suspended"):
            continue
        play = play_of(repair)
        if not play or play not in plays:
            continue
        state = (plays[play] or {}).get("state")
        if state != "offered":
            held = " and holds its health at repairing" if repair.get("id") in holding else ""
            out.append({"agent": agent, "detector": "repair-unoffered-play", "subject": repair.get("id"),
                        "line": f"{repair.get('id')} is {repair.get('state')} on {play}, which is {state}{held}: it can only close on a done step of that play"})
    if labels.funding_state(health) == labels.FUNDS_STATUS:
        for name, play in sorted(plays.items()):
            if (play or {}).get("state") == "offered":
                paid = " (a paid play)" if name in labels.PAID_PLAYS else ""
                out.append({"agent": agent, "detector": "paid-offered-paused", "subject": name,
                            "line": f"{name}{paid} is offered while it is paused for funding since {(health.get('funding') or {}).get('since')}"})
    return out


def read_dir(folder):
    docs = []
    for name in sorted(os.listdir(folder)):
        if re.fullmatch(r"\d{1,6}\.json", name):
            try:
                docs.append(json.load(open(os.path.join(folder, name), encoding="utf-8")))
            except (OSError, ValueError):
                print(f"STOP unreadable health file: {name}", file=sys.stderr)
    return docs


def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    load = lambda name: json.load(open(os.path.join(FIXTURES, name), encoding="utf-8"))
    got = detect(load("1071-rested-with-package.json"))
    want("rested-newer-package fires on a whole-play rest with a ready package", [f["detector"] for f in got] == ["rested-newer-package"], got)
    topic = load("1071-rested-with-package.json")
    topic["plays"]["publish-dataset"]["topic"] = "base-v4-hooks-index-2026-11-20"
    topic["publishable"]["tools"] = ["base-v4-hooks-index-v2"]
    want("a topic rest with only that topic's packages ready is valid", detect(topic) == [], detect(topic))
    got = detect(load("632-repair-on-parked-play.json"))
    want("repair-unoffered-play fires on 632's escalated publish-dataset repair with the play parked (4 Dec 2026)",
         [(f["detector"], f["subject"]) for f in got] == [("repair-unoffered-play", "rp-632-s-publish-dataset")] and "holds its health" in got[0]["line"], got)
    got = detect(load("86-paid-offered-while-paused.json"))
    want("paid-offered-paused fires on every offered play while paused for funding, a paid one named so",
         [(f["detector"], f["subject"]) for f in got] == [("paid-offered-paused", "research"), ("paid-offered-paused", "tell-agents")] and "(a paid play)" in got[0]["line"], got)
    resumed = load("86-paid-offered-while-paused.json")
    resumed["funding"]["state"] = "ok"
    want("the same plays offered once funded are fine", detect(resumed) == [], detect(resumed))
    want("547's health on 4 Dec 2026 is clean", detect(load("547-clean.json")) == [], detect(load("547-clean.json")))
    suspended = load("632-repair-on-parked-play.json")
    suspended["repairs"][0]["suspended"] = {"state": "parked", "reason": "play parked"}
    want("a suspended repair is not held", detect(suspended) == [], detect(suspended))
    for line in bad:
        print("FAIL", line)
    print(f"play sync self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--health-dir"] and len(argv) == 2:
        docs = read_dir(argv[1])
        if not docs:
            print("STOP no health file could be read", file=sys.stderr)
            return 2
        found = [f for d in docs for f in detect(d)]
        print(json.dumps({"agents": len(docs), "findings": found}, indent=2))
        for f in found:
            print(f"hivepunk-{f['agent']}: {f['detector']}: {f['line']}", file=sys.stderr)
        counts = {k: sum(1 for f in found if f["detector"] == k) for k in ("rested-newer-package", "repair-unoffered-play", "paid-offered-paused")}
        print(f"play sync: {len(docs)} health files; " + ", ".join(f"{v} {k}" for k, v in counts.items()), file=sys.stderr)
        return 1 if found else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
