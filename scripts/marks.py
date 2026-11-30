#!/usr/bin/env python3
"""Who set a mark, and when (30 Nov 2026 dev add-on, section 95, a clause on row 142 item 4 and guard 323; guard 398).

In the ERC-8524 reference registry anyone could set the flagged bit, only the owner could clear it, and nothing said who
had set it. Here every "mismatch", "disputed" or "checking" mark on a row (a Claim Watch day file's rows and the
verdict cards inside them, and any record of this repository that carries one) names who set it and when:

  set_by   {"agent": <the agent or check that set it>, "operator": <who runs that agent>}
  set_at   UTC, 2026-12-01T07:10:00Z

A mark never sets or clears "checked" (or a REPRODUCED re-run): only a new re-run does. Clearing a mismatch needs a new
re-run, never an edit of the mark. checked_after() is that rule, and the only place here a mark meets the checked state.

  marks.py --self-test             the fixtures (fixtures/marks/): a mark with no set_by or set_at fails, a stamped one
                                   passes, a mismatch or dispute leaves checked as it was, a re-run alone changes it
  marks.py --check FILE...         every mark in each JSON or JSONL file; exit 1 on a problem. A Claim Watch day file
                                   written by the agents service is report-only until MARKS_ENFORCED_FROM, while the
                                   host learns to write the two fields (--enforce-now checks it today)

Only reads files."""
import datetime, json, pathlib, re, sys

MARK_WORDS = {"mismatch", "disputed", "checking"}
MARK_OUTCOMES = {"PIN_HASH_MISMATCH", "CHECKING_VERSION"}
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
MARKS_ENFORCED_FROM = "2026-12-03"
CHECKED = {"checked", "REPRODUCED"}


def mark_of(row):
    """The mark a row carries ("mismatch", "disputed", "checking", or an outcome word naming one), or None."""
    if not isinstance(row, dict):
        return None
    for key in ("outcome", "state", "card", "mark"):
        value = row.get(key)
        if not isinstance(value, str):
            continue
        word = value.split(",")[0].strip()
        if word in MARK_WORDS or value in MARK_OUTCOMES:
            return value
    return None


def stamp(row, agent, operator, at):
    """The row with set_by and set_at when it carries a mark, and each mark inside its verdict cards; others as given."""
    out = dict(row)
    if isinstance(out.get("verdicts"), list):
        out["verdicts"] = [stamp(v, agent, operator, at) for v in out["verdicts"]]
    if mark_of(out):
        out["set_by"] = {"agent": agent, "operator": operator}
        out["set_at"] = at
    return out


def problems(row, where):
    out = []
    inner_rows = row.get("verdicts") if isinstance(row, dict) and isinstance(row.get("verdicts"), list) else []
    for i, inner in enumerate(inner_rows):
        out += problems(inner, f"{where} verdict {i}")
    mark = mark_of(row)
    if not mark:
        return out
    by = row.get("set_by")
    if not (isinstance(by, dict) and isinstance(by.get("agent"), str) and by["agent"].strip() and isinstance(by.get("operator"), str) and by["operator"].strip()):
        out.append(f"{where}: a {mark!r} mark with no set_by (agent and operator)")
    if not (isinstance(row.get("set_at"), str) and STAMP.match(row["set_at"])):
        out.append(f"{where}: a {mark!r} mark with no set_at (UTC)")
    return out


def checked_after(state, event):
    """The checked state after an event. Only a re-run ({"kind": "rerun", "result": ...}) moves it; a mark
    ({"kind": "mark", ...}) never sets it and never clears it."""
    if not isinstance(event, dict) or event.get("kind") != "rerun":
        return state
    return "checked" if event.get("result") == "REPRODUCED" else "not checked"


def rows_in(path):
    text = pathlib.Path(path).read_text(encoding="utf-8")
    if str(path).endswith(".jsonl"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def enforced(today=None):
    return (today or datetime.datetime.now(datetime.timezone.utc).date().isoformat()) >= MARKS_ENFORCED_FROM


def check(paths, enforce=None):
    found = []
    for path in paths:
        for n, row in enumerate(rows_in(path), 1):
            found += problems(row, f"{path}:{n}")
    return found


def self_test():
    bad, n = [], [0]

    def ok(cond, what):
        n[0] += 1
        if not cond:
            bad.append(what)
    folder = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "marks"
    ok(check([folder / "unstamped.jsonl"]), "a mark with no set_by or set_at must fail (guard 398)")
    ok(not check([folder / "stamped.jsonl"]), f"stamped marks pass: {check([folder / 'stamped.jsonl'])}")
    unstamped = rows_in(folder / "unstamped.jsonl")
    restamped = [stamp(r, "claim-watch", "hivemindos", "2026-12-01T07:10:00Z") for r in unstamped]
    ok(not any(problems(r, "x") for r in restamped), "stamp() fills every mark, inside verdict cards too")
    ok(all("set_by" not in r for r in restamped if not mark_of(r)), "a row with no mark is left as it was")
    # A mismatch or dispute never sets or clears checked; a new re-run does.
    for mark in ("mismatch", "disputed", "checking"):
        ok(checked_after("checked", {"kind": "mark", "mark": mark}) == "checked", f"a {mark} mark leaves checked")
        ok(checked_after("not checked", {"kind": "mark", "mark": mark}) == "not checked", f"a {mark} mark never sets checked")
    ok(checked_after("checked", {"kind": "rerun", "result": "DIFFERENT"}) == "not checked", "a re-run that differs clears it")
    ok(checked_after("not checked", {"kind": "rerun", "result": "REPRODUCED"}) == "checked", "a re-run that reproduces sets it")
    ok(not enforced("2026-12-02") and enforced(MARKS_ENFORCED_FROM), "the day file is report-only before its date")
    for b in bad:
        print("FAIL", b)
    print(f"marks self-test: {n[0] - len(bad)} of {n[0]}")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--check"] and len(argv) > 1:
        paths = [a for a in argv[1:] if not a.startswith("--")]
        found = check(paths)
        for p in found:
            print(p)
        strict = "--enforce-now" in argv or enforced()
        print(f"guard 398: {len(found)} marks without set_by or set_at" + ("" if strict or not found else f" (report-only until {MARKS_ENFORCED_FROM})"))
        return 1 if found and strict else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
