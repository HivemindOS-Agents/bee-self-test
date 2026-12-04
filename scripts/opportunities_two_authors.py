#!/usr/bin/env python3
"""B-38r (16 Nov 2026 checklist B-38, leftover B-38r1): each funded agent has at least one pickable item that two or more
distinct outside authors asked for (HB-050 section 10: "at least 1 pickable item with 2 or more distinct outside
authors from asks no more than 30 days old, re-read within 7 days").

Reads each agent's public OPPORTUNITIES.md, which the host writes from its registry: an item block starts at
"## opp-", its demand line reads "- Demand: <n> distinct outside author(s), ...", and it is pickable when its Tier line
reads pickable or its Status is Picked or Building (a picked item leaves the queue's tiers). The host only counts an ask
that is at most 30 days old, re-read within 7 days, classified as an ask and by an outside author, so the count on the
line already holds those rules (core agent-opportunity.ts agentOppDemand). Since the owner's 25 Nov decision (D11),
one ask admits an item; this check keeps HB-050's bar of two.

The author-origin rule (4 Dec 2026 leftover row B-38r; core agent-opportunity-origin.ts): an author counts only if
the ask existed before the agent read it, and a self-made or invited author never counts. OPPORTUNITIES.md quotes each
ask with its author and the day it was asked, and an item with its "Candidate since" day, the day the agent listed it
(it had read the source by then). So an item passes only when 2 or more distinct quoted, counted asks by non-Hive
authors were asked no later than that day, as well as its Demand line reading 2 or more. Read to the day, not the
minute; a Hive account's first post in a thread is not in the file, so that half of the rule is core's alone.

    python3 scripts/opportunities_two_authors.py            # the funded agents: 547, 632, 1071
    python3 scripts/opportunities_two_authors.py 86 667     # others
    python3 scripts/opportunities_two_authors.py --self-test

Exit 0: every agent has one. 1: an agent has none (each is printed with its best item). 2: a file could not be read.
"""
import re
import sys
import urllib.error
import urllib.request

AGENTS = ["547", "632", "1071"]
RAW = "https://raw.githubusercontent.com/HivemindOS-Agents/hivepunk-{n}/main/OPPORTUNITIES.md"
LEAST = 2
DEMAND = re.compile(r"^- Demand:\s*(\d+) distinct outside authors?\b", re.M)
PICKABLE = re.compile(r"^- Tier:\s*pickable\b|^- Status:\s*(Picked|Building) since\b", re.M | re.I)
SINCE = re.compile(r"^- Status:\s*\w[\w ]*? since (\d{4}-\d\d-\d\d)", re.M)
ASK = re.compile(r'^\s+- ".*" by ([^,\s]+), \S+ \(asked (\d{4}-\d\d-\d\d)\b[^)]*\)(.*)$', re.M)
HIVE = re.compile(r"^(hivepunk-\d+(-[0-9a-f]{6,})?|drifterpixel|hivemindos-agents|hivemindos-agent-repos(\[bot\])?|hivemindos-app(\[bot\])?|liamvisionary|bee-\d+.*)$", re.I)


def origin_authors(block):
    """Distinct counted, non-Hive authors whose ask was made no later than the day the item was listed (B-38r)."""
    since = SINCE.search(block)
    first = since.group(1) if since else None
    names = set()
    for author, asked, rest in ASK.findall(block):
        if "not counted" in rest or HIVE.match(author) or not first or asked > first:
            continue
        names.add(author.lower())
    return len(names)


def items(text):
    """(id, authors on its Demand line, pickable, authors the origin rule lets count) for each item block."""
    out = []
    for block in re.split(r"\n(?=## opp-)", text or ""):
        if not block.startswith("## opp-"):
            continue
        ident = block.split("\n", 1)[0][3:].split(" ", 1)[0].strip()
        demand = DEMAND.search(block)
        out.append((ident, int(demand.group(1)) if demand else 0, bool(PICKABLE.search(block)), origin_authors(block)))
    return out


def check(text):
    """(passes, why)."""
    found = items(text)
    good = [i for i in found if i[2] and i[1] >= LEAST and i[3] >= LEAST]
    if good:
        return True, f"{good[0][0]}: pickable, {good[0][1]} distinct outside authors"
    invited = [i for i in found if i[2] and i[1] >= LEAST]
    if invited:
        return False, f"{invited[0][0]}: pickable with {invited[0][1]} outside authors, but only {invited[0][3]} asked before the agent listed it (B-38r origin)"
    pickable = sorted((i for i in found if i[2]), key=lambda i: -i[1])
    best = max(found, key=lambda i: i[1], default=None)
    if pickable:
        return False, f"{len(found)} items; the pickable ones have at most {pickable[0][1]} outside author{'s' if pickable[0][1] != 1 else ''} ({pickable[0][0]})"
    return False, f"{len(found)} items, none pickable" + (f"; the most asked is {best[0]} with {best[1]}" if best else "")


def self_test():
    asks = ('- Asks: 2 quoted\n  - "Export crashes on a blank row." by ana-dev, https://github.com/a/b/issues/1 (asked 2026-11-28, last activity 2026-11-29, read 2026-11-30, sha256 aaaaaaaaaaaa)\n'
            '  - "Same crash for me." by bea-ops, https://github.com/a/b/issues/2 (asked 2026-11-29, last activity 2026-11-29, read 2026-11-30, sha256 bbbbbbbbbbbb)\n')
    two = "# x\n\n## opp-547-1 · A\n\n- Status: Candidate since 2026-11-30\n- Tier: pickable\n- Demand: 2 distinct outside authors, 2 with a classified ask\n" + asks
    one = "# x\n\n## opp-547-2 · B\n\n- Status: Picked since 2026-11-30\n- Demand: 1 distinct outside author, 1 with a classified ask\n"
    watch = "# x\n\n## opp-547-3 · C\n\n- Status: Candidate since 2026-11-28\n- Tier: watch (queue)\n- Demand: 3 distinct outside authors, 0 with a classified ask\n"
    building = "# x\n\n## opp-632-4 · D\n\n- Status: Building since 2026-11-29\n- Demand: 2 distinct outside authors, 2 with a classified ask\n" + asks
    assert check(two) == (True, "opp-547-1: pickable, 2 distinct outside authors")
    assert check(building)[0], "a picked item with two authors counts"
    assert check(one) == (False, "1 items; the pickable ones have at most 1 outside author (opp-547-2)"), check(one)
    assert check(watch)[0] is False and "none pickable" in check(watch)[1], "demand on a watch item is not a pickable item"
    assert check(one + watch.split("\n", 2)[2] + two.split("\n", 2)[2])[0], "one good item among others is enough"
    assert check("# x\n")[0] is False
    # B-38r origin: an ask made after the item was listed is invited; a Hive author is self-made; a not-counted ask is out.
    late = two.replace("asked 2026-11-29", "asked 2026-12-01")
    assert check(late)[0] is False, "an ask made after the agent listed the item does not count"
    hive = two.replace("by bea-ops", "by hivepunk-547")
    assert check(hive)[0] is False, "a Hive account's ask is self-made"
    unread = two.replace("sha256 bbbbbbbbbbbb)", "sha256 bbbbbbbbbbbb) · not counted: classified as other, not an ask")
    assert check(unread)[0] is False, "an ask the host did not count is not an author here"
    same = two.replace("by bea-ops", "by Ana-Dev")
    assert check(same)[0] is False, "one author twice is one author"
    assert check(two.split("- Asks:")[0])[0] is False, "a Demand line with no quoted asks is not read as two authors"
    print("opportunities_two_authors: 11 fixtures pass")
    return 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    agents = argv or AGENTS
    failed, unread = 0, 0
    for n in agents:
        try:
            with urllib.request.urlopen(urllib.request.Request(RAW.format(n=n), headers={"user-agent": "bee-self-test"}), timeout=30) as answer:
                text = answer.read().decode("utf-8")
        except (urllib.error.URLError, OSError) as error:
            print(f"UNREAD #{n}: OPPORTUNITIES.md could not be read ({error})")
            unread += 1
            continue
        ok, why = check(text)
        print(f"{'PASS' if ok else 'FAIL'} #{n}: {why}")
        failed += 0 if ok else 1
    print(f"opportunities_two_authors: {len(agents) - failed - unread} of {len(agents)} agents have a pickable item with {LEAST} or more outside authors")
    return 2 if unread else 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
