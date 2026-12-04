#!/usr/bin/env python3
"""HB-084 (23 Nov 2026 v4 add-on; 4 Dec 2026 leftover rows): the outside-account safeguards a Hive-wide pause lifts on.

The four, in the add-on's words: one machine account (no automation on personal accounts) with a read-only default;
hard write caps, bulk operations included; no duplicate outside items, and withdraw when a maintainer asks; disclosure on
every outside item, with no promotion. bee-scouts outside/safeguards.json lists each one with the checks that show it
and each check's last result and date. HivemindOS reads the same list before the owner may lift a Hive-wide pause
(core agent-outside-desk.ts agentOutsideGlobalPauseClear): a list that is missing, unreadable or older than 8 days keeps
the pause.

This check fails when a safeguard has no check, or none of its checks passes:

  - the list cannot be read or parsed                                    STOP, exit 2 (never a pass)
  - one of the four ids is missing, or has no check                      exit 1
  - none of a safeguard's checks reads "pass"                            exit 1
  - a check of kind "live-gate" names a check id this run's live gate recorded (--ledger): its recorded exit decides,
    not the list's word, so a list that says pass beside a red run fails
A check dated more than 8 days ago is printed as stale (the lift refuses it); it does not fail this check, since the list
is refreshed when the owner means to lift.

    python3 scripts/outside_safeguards.py [--list PATH_OR_URL] [--ledger LIVE_GATE.jsonl] [--today YYYY-MM-DD]
    python3 scripts/outside_safeguards.py --self-test
"""
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

LIST = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-scouts/main/outside/safeguards.json"
IDS = ("machine-account", "write-caps", "no-duplicates", "disclosure")
MAX_AGE = datetime.timedelta(days=8)


def load(where):
    """The list's text, or None when it cannot be read."""
    try:
        if where.startswith("https://"):
            with urllib.request.urlopen(urllib.request.Request(where, headers={"user-agent": "bee-self-test"}), timeout=30) as answer:
                return answer.read().decode("utf-8")
        return open(where, encoding="utf-8").read()
    except (OSError, urllib.error.URLError, ValueError):
        return None


def gate_exits(path):
    """{check id: last recorded exit} from a live_gate.py ledger."""
    out = {}
    if not path or not os.path.exists(path):
        return out
    for line in open(path, encoding="utf-8").read().splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and isinstance(e.get("check"), str):
            out[e["check"]] = e.get("exit") if "unread" not in e else 2
    return out


def check(text, exits, today):
    """(problems, stale, stop): stop is a reason the list could not be read, else None."""
    try:
        doc = json.loads(text) if text else None
    except ValueError:
        doc = None
    if not isinstance(doc, dict) or not isinstance(doc.get("safeguards"), list):
        return [], [], "the safeguard list could not be read or parsed"
    problems, stale = [], []
    by_id = {s.get("id"): s for s in doc["safeguards"] if isinstance(s, dict)}
    for sid in IDS:
        one = by_id.get(sid)
        checks = [c for c in (one or {}).get("checks") or [] if isinstance(c, dict)]
        if not checks:
            problems.append(f"{sid}: no check")
            continue
        passing = []
        for c in checks:
            result = c.get("result")
            gate = c.get("gate")
            if c.get("kind") == "live-gate" and gate in exits:
                result = "pass" if exits[gate] == 0 else f"fail (this run's live gate: {gate} exit {exits[gate]})"
            if result == "pass":
                passing.append(c)
            try:
                if today - datetime.date.fromisoformat(str(c.get("at"))[:10]) > MAX_AGE:
                    stale.append(f"{sid}: {c.get('check')} last read {c.get('at')}")
            except ValueError:
                stale.append(f"{sid}: {c.get('check')} has no readable date")
        if not passing:
            problems.append(f"{sid}: no passing check ({'; '.join(str(c.get('check')) + ' ' + str(c.get('result')) for c in checks)})")
    return problems, stale, None


def self_test():
    today = datetime.date(2026, 12, 5)
    good = {"v": 1, "safeguards": [{"id": i, "checks": [{"check": f"{i} test", "kind": "core-test", "result": "pass", "at": "2026-12-04"}]} for i in IDS]}
    good["safeguards"][3]["checks"].append({"check": "B-43r outside_bodies", "kind": "live-gate", "gate": "B-43r outside_bodies", "result": "pass", "at": "2026-12-04"})
    bad = []
    cases = [
        ("a list whose four safeguards pass", json.dumps(good), {}, 0, None),
        ("an unreadable list is a STOP", "{nope", {}, 0, "stop"),
        ("no list at all is a STOP", None, {}, 0, "stop"),
    ]
    missing = json.loads(json.dumps(good))
    missing["safeguards"] = missing["safeguards"][1:]
    cases.append(("a safeguard left out fails", json.dumps(missing), {}, 1, None))
    failing = json.loads(json.dumps(good))
    failing["safeguards"][1]["checks"][0]["result"] = "fail"
    cases.append(("a safeguard whose one check fails fails", json.dumps(failing), {}, 1, None))
    cases.append(("a live-gate check red in this run fails though the list says pass",
                  json.dumps({**good, "safeguards": good["safeguards"][:3] + [{"id": "disclosure", "checks": [good["safeguards"][3]["checks"][1]]}]}),
                  {"B-43r outside_bodies": 1}, 1, None))
    cases.append(("a live-gate check green in this run passes", json.dumps(good), {"B-43r outside_bodies": 0}, 0, None))
    for name, text, exits, want, stop in cases:
        problems, _, why = check(text, exits, today)
        if stop and not why:
            bad.append(f"{name}: no STOP")
        if not stop and (why or len(problems) != want):
            bad.append(f"{name}: {problems} {why}")
    old = json.loads(json.dumps(good))
    old["safeguards"][0]["checks"][0]["at"] = "2026-11-20"
    problems, stale, _ = check(json.dumps(old), {}, today)
    if problems or len(stale) != 1:
        bad.append(f"a stale check is printed, not failed: {problems} {stale}")
    for b in bad:
        print("FAIL:", b)
    total = len(cases) + 1
    print(f"outside_safeguards self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    where, ledger, today = LIST, None, datetime.datetime.now(datetime.timezone.utc).date()
    while argv:
        if argv[0] == "--list" and len(argv) > 1:
            where, argv = argv[1], argv[2:]
        elif argv[0] == "--ledger" and len(argv) > 1:
            ledger, argv = argv[1], argv[2:]
        elif argv[0] == "--today" and len(argv) > 1:
            today, argv = datetime.date.fromisoformat(argv[1]), argv[2:]
        else:
            print(__doc__)
            return 2
    problems, stale, stop = check(load(where), gate_exits(ledger), today)
    if stop:
        print(f"STOP unparseable_security_setting: {where}: {stop}; a Hive-wide pause stays")
        return 2
    for line in stale:
        print(f"STALE {line} (a lift refuses a check older than 8 days)")
    for line in problems:
        print(f"FAIL {line}")
    print(f"outside_safeguards: {len(IDS) - len(problems)} of {len(IDS)} safeguards have a passing check")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
