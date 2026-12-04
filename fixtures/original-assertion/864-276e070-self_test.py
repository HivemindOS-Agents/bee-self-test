#!/usr/bin/env python3
"""Offline self-test for the herdr-5799 repro checklist.

Reads only repro_items.json and repro_checklist.md in this folder.
No network, no sockets. Exits 0 only if every check passes.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REQUIRED_FIELDS = {"id", "category", "detail_needed", "why", "status", "priority"}
STATUSES = {"missing", "provided", "not-applicable"}
PRIORITIES = {"high", "medium", "low"}
CATEGORIES = {"environment", "work", "evidence", "reproduction", "close-out"}


def main():
    failures = []

    def check(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            failures.append(name)

    with open(os.path.join(HERE, "repro_items.json"), encoding="utf-8") as f:
        data = json.load(f)
    with open(os.path.join(HERE, "repro_checklist.md"), encoding="utf-8") as f:
        md = f.read()

    check("issue is 5799", data.get("issue") == 5799)
    check("agent is Copilot", data.get("agent") == "Copilot")
    check("account is JOYGB", data.get("account") == "JOYGB")
    check("claim mentions idle during work", data.get("claim") == "idle during work")
    check("confirmed list non-empty", bool(data.get("confirmed")))
    check("not_confirmed list non-empty", bool(data.get("not_confirmed")))

    items = data.get("items", [])
    check("at least 10 items", len(items) >= 10)
    ids = [i.get("id", "") for i in items]
    check("ids unique", len(ids) == len(set(ids)))
    check("ids in R-NN form", all(x.startswith("R-") and x[2:].isdigit() for x in ids))
    check("ids sorted", ids == sorted(ids))

    for item in items:
        ok = REQUIRED_FIELDS <= set(item)
        ok = ok and item["status"] in STATUSES
        ok = ok and item["priority"] in PRIORITIES
        ok = ok and item["category"] in CATEGORIES
        ok = ok and bool(item["detail_needed"].strip()) and bool(item["why"].strip())
        check("item %s complete" % item.get("id", "?"), ok)

    check("every JSON id appears in Markdown", all(i in md for i in ids))
    check("every JSON detail appears in Markdown", all(i["detail_needed"] in md for i in items))
    check("markdown checklist boxes match item count", md.count("- [ ]") == len(items))
    check("markdown names issue 5799", "5799" in md)
    check("markdown names Copilot and JOYGB", "Copilot" in md and "JOYGB" in md)
    # No item may be pre-marked provided: nothing was actually supplied.
    check("no item pre-marked provided", all(i["status"] == "missing" for i in items))

    print("--- %d failure(s) ---" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
