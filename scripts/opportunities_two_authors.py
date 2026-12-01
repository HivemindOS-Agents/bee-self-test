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


def items(text):
    """(id, authors, pickable) for each item block."""
    out = []
    for block in re.split(r"\n(?=## opp-)", text or ""):
        if not block.startswith("## opp-"):
            continue
        ident = block.split("\n", 1)[0][3:].split(" ", 1)[0].strip()
        demand = DEMAND.search(block)
        out.append((ident, int(demand.group(1)) if demand else 0, bool(PICKABLE.search(block))))
    return out


def check(text):
    """(passes, why)."""
    found = items(text)
    good = [i for i in found if i[2] and i[1] >= LEAST]
    if good:
        return True, f"{good[0][0]}: pickable, {good[0][1]} distinct outside authors"
    pickable = sorted((i for i in found if i[2]), key=lambda i: -i[1])
    best = max(found, key=lambda i: i[1], default=None)
    if pickable:
        return False, f"{len(found)} items; the pickable ones have at most {pickable[0][1]} outside author{'s' if pickable[0][1] != 1 else ''} ({pickable[0][0]})"
    return False, f"{len(found)} items, none pickable" + (f"; the most asked is {best[0]} with {best[1]}" if best else "")


def self_test():
    two = "# x\n\n## opp-547-1 · A\n\n- Status: Candidate since 2026-11-30\n- Tier: pickable\n- Demand: 2 distinct outside authors, 2 with a classified ask\n"
    one = "# x\n\n## opp-547-2 · B\n\n- Status: Picked since 2026-11-30\n- Demand: 1 distinct outside author, 1 with a classified ask\n"
    watch = "# x\n\n## opp-547-3 · C\n\n- Status: Candidate since 2026-11-28\n- Tier: watch (queue)\n- Demand: 3 distinct outside authors, 0 with a classified ask\n"
    building = "# x\n\n## opp-632-4 · D\n\n- Status: Building since 2026-11-29\n- Demand: 2 distinct outside authors, 2 with a classified ask\n"
    assert check(two) == (True, "opp-547-1: pickable, 2 distinct outside authors")
    assert check(building)[0], "a picked item with two authors counts"
    assert check(one) == (False, "1 items; the pickable ones have at most 1 outside author (opp-547-2)"), check(one)
    assert check(watch)[0] is False and "none pickable" in check(watch)[1], "demand on a watch item is not a pickable item"
    assert check(one + watch.split("\n", 2)[2] + two.split("\n", 2)[2])[0], "one good item among others is enough"
    assert check("# x\n")[0] is False
    print("opportunities_two_authors: 6 fixtures pass")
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
