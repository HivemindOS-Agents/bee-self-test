#!/usr/bin/env python3
"""Self-test for make_dataset.py. Runs alone in this folder, no network.

Checks the CSV header and rows against the fetched issue 5799 facts and
the 15 repro-checklist items, round-trips through a temp file, and runs
the CLI. Exits 0 only when every check passes.
"""
import csv
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_dataset as md  # noqa: E402

EXPECTED_HEADER = ["issue_number", "title", "state", "url", "author",
                   "labels", "comments", "created_at", "updated_at",
                   "source", "repro_id", "category", "checklist_item",
                   "status"]
EXPECTED_IDS = ["R-%02d" % n for n in range(1, 16)]


def main():
    failures = []

    def check(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            failures.append(name)

    text = md.rows_to_csv(md.build_rows())
    lines = text.strip().splitlines()
    check("header matches expected columns", lines[0].split(",") == EXPECTED_HEADER)
    check("fieldnames match header", md.FIELDNAMES == EXPECTED_HEADER)
    check("one row per checklist item (15 rows + header)", len(lines) == 16)

    rows = list(csv.DictReader(lines))
    check("csv parses to 15 rows", len(rows) == 15)
    check("repro ids are R-01..R-15 in order",
          [r["repro_id"] for r in rows] == EXPECTED_IDS)
    check("every status is missing", all(r["status"] == "missing" for r in rows))
    check("every category non-empty", all(r["category"] for r in rows))
    check("every checklist item non-empty", all(r["checklist_item"] for r in rows))

    first = rows[0]
    check("issue number 5799", first["issue_number"] == "5799")
    check("title", first["title"] == "Copilot sidebar shows idle during work")
    check("state open", first["state"] == "open")
    check("url is issue URL",
          first["url"] == "https://github.com/herdrdev/herdr/issues/5799")
    check("source is issue URL", first["source"] == first["url"])
    check("author", first["author"] == "KevInTheCloud5617")
    check("labels exact set",
          first["labels"].split(";") == ["bug", "windows", "p2",
                                          "agent-detection", "triaged"])
    check("comments 9", first["comments"] == "9")
    check("created 2026-11-04", first["created_at"] == "2026-11-04T13:31:12Z")
    check("updated 2026-11-30", first["updated_at"] == "2026-11-30T20:14:49Z")
    check("issue fields identical on every row",
          all(all(r[k] == first[k] for k in EXPECTED_HEADER[:10]) for r in rows))

    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.csv")
        check("CLI returns 0", md.main(["--out", out]) == 0)
        with open(out, encoding="utf-8") as f:
            reread = list(csv.DictReader(f))
        check("CLI output round-trips to same rows", reread == rows)
        check("write_csv returns same text as rows_to_csv",
              md.write_csv(os.path.join(d, "o2.csv")) == text)

    sample = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "issue_5799.csv")
    if os.path.exists(sample):
        with open(sample, encoding="utf-8") as f:
            sample_rows = list(csv.DictReader(f))
        check("committed issue_5799.csv matches generator output",
              sample_rows == rows)
    else:
        check("committed issue_5799.csv matches generator output", False)

    print("--- %d failure(s) ---" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
