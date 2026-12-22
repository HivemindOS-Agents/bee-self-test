"""P4 (22 Dec 2026): the agents' shared lists in bee-scouts were each written, or checked, in the last seven days.

HivemindOS writes leads/leads.json, opportunities.json and needs.json at least once a day, and checks every skill of
skills/registry.json at its pinned address once a day, which stamps `checkedAt` even when no agent added a skill. Before,
leads.json said 1 December and the registry 15 November for weeks and nothing noticed. A build stamp is not read: each
list's own `updatedAt` or `checkedAt` is, and a list with neither is stale.

    python3 scripts/shared_lists_fresh.py [--now ISO] [FOLDER]     FOLDER: a checkout of bee-scouts, in place of the web
    python3 scripts/shared_lists_fresh.py --self-test

Exit 0: every list is fresh. 1: a stale list, or a listed skill whose bytes changed. 2: a list could not be read, never
a pass.
"""
import datetime
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from feed_freshness import parse_time  # noqa: E402

FRESH_DAYS = 7
RAW = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-scouts/main/"
LISTS = (("leads/leads.json", "updatedAt"), ("opportunities.json", "updatedAt"), ("needs.json", "updatedAt"), ("skills/registry.json", "checkedAt"))


def problems(path, field, body, now):
    """What is wrong with one list, in words; an empty list when it is fresh."""
    at = parse_time(body.get(field)) if isinstance(body, dict) else None
    if at is None:
        return ["stale: %s has no readable %s" % (path, field)]
    out = []
    if now - at > datetime.timedelta(days=FRESH_DAYS):
        out.append("stale: %s, %s %s is %d days old (most %d)" % (path, field, body[field], (now - at).days, FRESH_DAYS))
    for version in body.get("changed") or []:
        out.append("changed: %s lists %s, whose bytes are no longer the ones pinned" % (path, version))
    return out


def read(path, folder):
    if folder:
        with open(os.path.join(folder, path), encoding="utf-8") as f:
            return json.load(f)
    with urllib.request.urlopen(urllib.request.Request(RAW + path, headers={"User-Agent": "bee-self-test-shared-lists"}), timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def self_test():
    now = parse_time("2026-12-22T12:00:00Z")
    cases = [
        ("fresh", problems("a", "updatedAt", {"updatedAt": "2026-12-15T12:00:00Z"}, now), 0),
        ("a second past seven days", problems("a", "updatedAt", {"updatedAt": "2026-12-15T11:59:59Z"}, now), 1),
        ("the leads list as it stood", problems("leads/leads.json", "updatedAt", {"updatedAt": "2026-12-01T14:46:05Z"}, now), 1),
        ("the registry as it stood", problems("skills/registry.json", "checkedAt", {"at": "2026-11-15T08:31:29.675Z"}, now), 1),
        ("checked today, one skill changed", problems("skills/registry.json", "checkedAt", {"checkedAt": "2026-12-22T07:20:04.120Z", "changed": ["aeon/x@1"]}, now), 1),
        ("not an object", problems("a", "updatedAt", [], now), 1),
    ]
    bad = [name for name, got, want in cases if len(got) != want]
    print("Results: %d/%d checks passed" % (len(cases) - len(bad), len(cases)))
    for name in bad:
        print("FAIL " + name)
    return 1 if bad else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    now = datetime.datetime.now(datetime.timezone.utc)
    if "--now" in argv:
        i = argv.index("--now")
        now = parse_time(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    folder = argv[0] if argv else None
    found, unread = [], []
    for path, field in LISTS:
        try:
            found += problems(path, field, read(path, folder), now)
        except (OSError, ValueError) as error:
            unread.append("unread: %s (%s)" % (path, type(error).__name__))
    for line in found + unread:
        print(line)
    if unread:
        return 2
    if found:
        return 1
    print("all %d shared lists are at most %d days old" % (len(LISTS), FRESH_DAYS))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
