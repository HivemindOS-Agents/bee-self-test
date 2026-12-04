#!/usr/bin/env python3
"""Ship times (3 Dec 2026 add-on, Part 2): a guard judges only what was written after its ship time.

The ship time is the UTC time in scripts/guard_ship_times.json, one line per guard, set in the commit that ships the
guard. A guard with no ship time refuses to run: ship_time() raises NoShipTime, and the guard exits 2 ("could not be
read"), never 0. Old lines are never edited, so a guard that judged them would be a count that cannot fall.

    python3 scripts/guard_ship.py --self-test
    python3 scripts/guard_ship.py GUARD          # prints the guard's ship time, exit 2 when it has none
"""
import datetime
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.path.join(HERE, "guard_ship_times.json")
UTC_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


class NoShipTime(Exception):
    pass


def ship_time(guard, path=PATH):
    """The guard's ship time as an aware UTC datetime. Raises NoShipTime when the file, the guard or a valid time is
    missing: the guard then refuses to run."""
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise NoShipTime(f"guard {guard}: {os.path.basename(path)} could not be read ({error.__class__.__name__}); a guard with no ship time refuses to run")
    at = (doc.get("guards") or {}).get(str(guard)) if isinstance(doc, dict) else None
    if not isinstance(at, str) or not UTC_TIME.match(at):
        raise NoShipTime(f"guard {guard}: no ship time in {os.path.basename(path)}; a guard with no ship time refuses to run")
    return datetime.datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def self_test():
    bad = []
    d = tempfile.mkdtemp(prefix="guard-ship-")
    p = os.path.join(d, "t.json")
    json.dump({"v": 1, "guards": {"1": "2026-12-04T19:00:00Z", "2": "4 Dec"}}, open(p, "w"))
    for guard in ("2", "3"):
        try:
            ship_time(guard, p)
            bad.append(f"guard {guard} with no valid ship time ran")
        except NoShipTime:
            pass
    try:
        ship_time("1", os.path.join(d, "absent.json"))
        bad.append("an absent file gave a ship time")
    except NoShipTime:
        pass
    if ship_time("1", p).isoformat() != "2026-12-04T19:00:00+00:00":
        bad.append("a valid ship time was misread")
    for g in json.load(open(PATH))["guards"]:
        try:
            ship_time(g)
        except NoShipTime as error:
            bad.append(str(error))
    for line in bad:
        print("FAIL", line)
    print(f"guard ship times self-test: {5 - min(len(bad), 5)} of 5 passed" if not bad else f"guard ship times self-test: {len(bad)} failure(s)")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if len(argv) != 1:
        print(__doc__)
        return 2
    try:
        print(ship_time(argv[0]).strftime("%Y-%m-%dT%H:%M:%SZ"))
    except NoShipTime as error:
        print(f"STOP {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
