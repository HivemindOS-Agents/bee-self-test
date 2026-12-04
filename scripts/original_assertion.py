#!/usr/bin/env python3
"""Guard 453 (2 Dec 2026 update row 219, HB-160; 3 Dec add-on, Part 2): a test-edit reopen still runs the original
failing assertion, by hash. This is the runner's side: it works the hash out again from public git history, so the host's
stored `originalAssertion` can be checked by anyone.

The rule (the extractor, extract() below):
  1. The first failing commit is the `sha` of the tool's first runner record that failed (`verdict` "failed", else
     `result` "failure") in this repository's history of results/<repo>/<tool>.json, at or after the repair's
     firstFailureAt (less 10 minutes); none there, the tool's earliest failing record. Its `file` is the check file
     (self_test.py when it names none).
  2. The failing check is named by the first line of that record's `tail` that reads as a failure: "FAIL <name>",
     "FAIL: <name>", "FAILED <name>", "not ok N - <name>" / "not ok N. <name>", or unittest's "FAIL: test_x (module.Class)".
  3. In the check file at the first failing commit, the assertion text is
       - the whole `def` of a function whose name is the named check (unittest's test_x), else
       - the innermost statement holding the longest string literal that the name starts with (at least 4
         characters): `check("ids sorted", ids == sorted(ids))` for "FAIL ids sorted" or "FAIL ids sorted: got ...";
     else (no check named, a name built at run time such as "item %s complete", or the file does not parse) the whole
     check file.
  4. The text is dedented and each line's trailing whitespace dropped; originalAssertion.sha256 is the sha256 of its
     UTF-8 bytes. `kind` says which of the three it was: function, statement or file.
An assertion is kept when the same rule, run on the check file at the passing commit, gives the same sha256: by the same
function or statement name, else the whole file. A test edited to pass (the literal reworded, the comparison loosened, the
check deleted) gives another hash and is not kept.

The live check (guard 453), over the health files' repair rows written after the guard's ship time
(scripts/guard_ship_times.json; with none the guard refuses to run):
  - a test-edit row (cause_code test-edit-green, or a cause that says a test edit made it green) has no
    originalAssertion {sha256, ranAt, passed};
  - its sha256 is not the one worked out here from the runner's first failing record of that tool;
  - its passed is true while the assertion, worked out at the tool's newest passing runner record, is not kept.

    python3 scripts/original_assertion.py --self-test
    python3 scripts/original_assertion.py extract AGENT_CLONE TOOL [--runner DIR]    # the hash, from the runner records
    python3 scripts/original_assertion.py check [--health-dir DIR] AGENT_CLONE...    # guard 453 (needs clones with history)

Exit 0: nothing wrong. 1: a problem. 2: an input could not be read, or the guard has no ship time.
"""
import ast
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard_ship  # noqa: E402
import repair_receipts  # noqa: E402
import security_input as si  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = "453"
FAILURE_LINE = [
    re.compile(r"^\s*FAIL(?:ED)?:\s+(test\w*)\s+\("),          # unittest: FAIL: test_x (module.Class)
    re.compile(r"^\s*FAIL(?:ED)?:?\s+(.+?)\s*$"),              # FAIL name / FAIL: name / FAILED name
    re.compile(r"^\s*not ok\s+\d+\s*[-.:]?\s*(.+?)\s*$"),     # TAP-style: not ok 3 - name / not ok 3. name
]
TEST_EDIT = re.compile(r"test edit made (?:it )?green|its own fix's test edit", re.I)
MIN_LITERAL = 4
SLACK = datetime.timedelta(minutes=10)


def ts(text):
    return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(datetime.timezone.utc)


def failed(record):
    return record.get("verdict") == "failed" if record.get("verdict") else record.get("result") == "failure"


def passed(record):
    return record.get("verdict") == "passed" if record.get("verdict") else record.get("result") == "success"


def check_name(tail):
    """The failing check named by the first failure line of a runner tail, or None."""
    for line in str(tail or "").splitlines():
        if re.match(r"^\s*-+\s*\d+\s+failure", line):
            continue
        for pattern in FAILURE_LINE:
            m = pattern.match(line)
            if m and m.group(1).strip():
                return m.group(1).strip()
    return None


def _clean(text):
    return "\n".join(l.rstrip() for l in textwrap.dedent(text).strip("\n").splitlines()) + "\n"


def assertion(source, name):
    """(kind, text) for one check file's source and a failing check's name (the rule in the docstring, step 3)."""
    whole = ("file", _clean(source))
    if not name:
        return whole
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return whole
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return "function", _clean(ast.get_source_segment(source, node, padded=True) or "")
    best = None
    for stmt in ast.walk(tree):
        if not isinstance(stmt, ast.stmt) or isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.While, ast.With, ast.Try)):
            continue
        for node in ast.walk(stmt):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= MIN_LITERAL and name.startswith(node.value):
                # The innermost statement wins: a later, deeper statement with the same literal replaces an outer one.
                if best is None or len(node.value) > len(best[0]) or (len(node.value) == len(best[0]) and stmt.lineno >= best[1].lineno):
                    best = (node.value, stmt)
    if best:
        return "statement", _clean(ast.get_source_segment(source, best[1], padded=True) or "")
    return whole


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=120, check=True).stdout


def runner_records(runner, repo_name, tool):
    """Every runner record of one tool, oldest first, from the history of results/<repo>/<tool>.json."""
    path = f"results/{repo_name}/{tool}.json"
    out = []
    try:
        shas = git(runner, "log", "--reverse", "--format=%H", "--", path).split()
    except (OSError, subprocess.SubprocessError):
        return out
    for sha in shas:
        try:
            rec = json.loads(git(runner, "show", f"{sha}:{path}"))
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("at") and rec.get("sha"):
            out.append(rec)
    return out


def first_failing(records, since=None):
    fails = [r for r in records if failed(r)]
    if since is not None:
        later = [r for r in fails if ts(r["at"]) >= since - SLACK]
        if later:
            return later[0]
    return fails[0] if fails else None


def extract(show, tool, record):
    """{sha256, kind, check, commit, ranAt} for a failing runner record. show(commit, path) gives a file's text there."""
    path = f"tools/{tool}/{record.get('file') or 'self_test.py'}"
    name = check_name(record.get("tail"))
    kind, text = assertion(show(record["sha"], path), name)
    return {"sha256": sha256(text), "kind": kind, "check": name if kind != "file" else None, "commit": record["sha"], "ranAt": record["at"], "file": path}


def kept(show, tool, original, record):
    """True when the original assertion, worked out again on the check file at `record`'s commit, has the same hash."""
    path = original.get("file") or f"tools/{tool}/self_test.py"
    try:
        source = show(record["sha"], path)
    except (OSError, subprocess.SubprocessError, KeyError):
        return False
    kind, text = assertion(source, original.get("check") if original.get("kind") != "file" else None)
    return kind == original.get("kind") and sha256(text) == original.get("sha256")


def row_time(row):
    times = []
    for k in ("closedAt", "lastObservedAt", "lastTryAt", "firstFailureAt"):
        try:
            if row.get(k):
                times.append(ts(row[k]))
        except (TypeError, ValueError):
            pass
    return max(times) if times else None


def test_edit_row(row):
    return row.get("cause_code") == "test-edit-green" or bool(TEST_EDIT.search(str(row.get("cause") or ""))) or isinstance(row.get("originalAssertion"), dict)


def row_problems(row, worked_out, kept_now):
    """Guard 453 on one test-edit row. worked_out: the extractor's record (or None when there is no failing runner record);
    kept_now: True/False/None (no passing record yet)."""
    rid = row.get("id")
    oa = row.get("originalAssertion")
    if not isinstance(oa, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(oa.get("sha256") or "")) or not oa.get("ranAt") or "passed" not in oa:
        return [f"{rid}: a test-edit row with no originalAssertion {{sha256, ranAt, passed}}"]
    out = []
    if worked_out is None:
        out.append(f"{rid}: originalAssertion cannot be worked out again: no failing runner record of {row.get('artifact')}")
    elif oa["sha256"] != worked_out["sha256"]:
        out.append(f"{rid}: originalAssertion.sha256 {oa['sha256'][:12]} is not the runner's {worked_out['sha256'][:12]} ({worked_out['kind']} at {worked_out['commit'][:7]})")
    if oa.get("passed") is True and kept_now is False:
        out.append(f"{rid}: originalAssertion.passed is true, and the assertion at the newest passing commit is not the original (the test was edited)")
    return out


# --------------------------------------------------------------------------------------------------------- live check
def check(clones, health_dir=None, runner=None, out=sys.stdout):
    try:
        since = guard_ship.ship_time(GUARD)
    except guard_ship.NoShipTime as error:
        print(f"STOP {error}", file=out)
        return 2
    runner = runner or os.path.join(HERE, "..")
    problems, unread, rows = [], [], 0
    for clone in clones:
        name = os.path.basename(os.path.normpath(clone))
        n = name.replace("hivepunk-", "")
        try:
            health = repair_receipts.read_health(n, health_dir)
        except si.Stop as error:
            unread.append(f"{name}: {error}")
            continue
        show = lambda sha, path, clone=clone: git(clone, "show", f"{sha}:{path}")  # noqa: E731
        for row in health.get("repairs") or []:
            when = row_time(row) if isinstance(row, dict) else None
            if not isinstance(row, dict) or when is None or when < since or not test_edit_row(row):
                continue
            rows += 1
            tool = str(row.get("artifact") or "")
            records = runner_records(runner, name, tool)
            first = first_failing(records, ts(row["firstFailureAt"]) if row.get("firstFailureAt") else None)
            worked, kept_now = None, None
            try:
                worked = extract(show, tool, first) if first else None
                last_pass = next((r for r in reversed(records) if passed(r)), None)
                if worked and last_pass:
                    kept_now = kept(show, tool, worked, last_pass)
            except (OSError, subprocess.SubprocessError) as error:
                # The check file is not at the commit its runner record names: the hash cannot be worked out, which is
                # the row's problem (exit 1), not an input this guard could not read.
                problems.append(f"{name}: {row.get('id')}: tools/{tool}/{(first or {}).get('file') or 'self_test.py'} is not readable at {(first or {}).get('sha', '')[:7]} ({error.__class__.__name__})")
                continue
            problems += [f"{name}: {p}" for p in row_problems(row, worked, kept_now)]
    for p in problems:
        print(f"guard 453: {p}", file=out)
    for u in unread:
        print(f"guard 453: unread: {u}", file=out)
    print(f"guard 453: {rows} test-edit row(s) written since {since.strftime('%Y-%m-%dT%H:%M:%SZ')}, {len(problems)} problem(s)", file=out)
    return 2 if unread else 1 if problems else 0


# ------------------------------------------------------------------------------------------------------------ fixtures
FIRST = '''import sys
failures = []
def check(name, ok):
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        failures.append(name)
items = [{"detail_needed": "a"}, {"detail_needed": "b"}]
md = "a"
check("every JSON id appears in Markdown", True)
check("every JSON detail appears in Markdown", all(i["detail_needed"] in md for i in items))
check("markdown names issue 5799", "5799" in md)
sys.exit(1 if failures else 0)
'''


def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    # 864's herdr-5799-repro-checklist: its first failing runner record (276e070, 1 Dec 04:34:42 UTC) names
    # "FAIL every JSON detail appears in Markdown"; the assertion is that one check(...) statement.
    tail = "PASS item R-15 complete\nPASS every JSON id appears in Markdown\nFAIL every JSON detail appears in Markdown\n--- 1 failure(s) ---"
    want("the check named by the first FAIL line", check_name(tail) == "every JSON detail appears in Markdown", check_name(tail))
    want("unittest's FAIL: test_x (mod.Class)", check_name("..F\nFAIL: test_rows (test_x.T)\nTraceback") == "test_rows")
    want("not ok N - name", check_name("ok 1 - a\nnot ok 2 - rows are sorted") == "rows are sorted")
    want("the --- N failure(s) --- line is not a check", check_name("--- 2 failure(s) ---") is None)
    kind, text = assertion(FIRST, "every JSON detail appears in Markdown")
    want("864: the failing check(...) statement", (kind, text) == ("statement", 'check("every JSON detail appears in Markdown", all(i["detail_needed"] in md for i in items))\n'), (kind, text))
    want("a name with a detail after it still finds its literal", assertion(FIRST, "every JSON detail appears in Markdown: 2 missing")[0] == "statement")
    want("a name built at run time is the whole file", assertion(FIRST, "item R-15 complete")[0] == "file")
    want("no name is the whole file", assertion(FIRST, None)[0] == "file")
    want("a file that does not parse is the whole file", assertion("def (:\n", "x")[0] == "file")
    unit = "import unittest\nclass T(unittest.TestCase):\n    def test_rows(self):\n        self.assertEqual(1, 1)\n"
    want("unittest: the whole def", assertion(unit, "test_rows") == ("function", "def test_rows(self):\n    self.assertEqual(1, 1)\n"), assertion(unit, "test_rows"))

    # Edited to pass (the comparison loosened, the literal reworded, the check deleted): another hash, not kept.
    files = {"fail": FIRST,
             "same": FIRST.replace('md = "a"', 'md = "ab"'),
             "loosened": FIRST.replace('all(i["detail_needed"] in md for i in items)', "True"),
             "reworded": FIRST.replace("every JSON detail appears", "most JSON details appear"),
             "deleted": FIRST.replace('check("every JSON detail appears in Markdown", all(i["detail_needed"] in md for i in items))\n', "")}
    show = lambda sha, path: files[sha]  # noqa: E731
    rec = {"sha": "fail", "at": "2026-12-01T04:34:42Z", "file": "self_test.py", "tail": tail}
    original = extract(show, "herdr-5799-repro-checklist", rec)
    want("extract names the commit, the file and the check", (original["commit"], original["file"], original["check"], original["kind"]) == ("fail", "tools/herdr-5799-repro-checklist/self_test.py", "every JSON detail appears in Markdown", "statement"), original)
    want("unedited: kept (the data was fixed, not the test)", kept(show, "herdr-5799-repro-checklist", original, {"sha": "same"}) is True)
    for edit in ("loosened", "reworded", "deleted"):
        want(f"test edited to pass ({edit}): another hash, not kept", kept(show, "herdr-5799-repro-checklist", original, {"sha": edit}) is False)

    # The real case, pinned: agent 864's herdr-5799-repro-checklist (fixtures/original-assertion, PINS.json names the
    # sources). Its runner record at 276e070 failed one check; 948a4b6 passed after 5beef41 rewrote the test.
    pins = os.path.join(HERE, "..", "fixtures", "original-assertion")
    real = json.load(open(os.path.join(pins, "864-first-failing-record.json"), encoding="utf-8"))
    for pin in json.load(open(os.path.join(pins, "PINS.json"), encoding="utf-8"))["fixtures"]:
        want(f"pinned {pin['file']} is the bytes PINS.json names", hashlib.sha256(open(os.path.join(pins, pin["file"]), "rb").read()).hexdigest() == pin["sha256"])
    show864 = lambda sha, path: open(os.path.join(pins, f"864-{sha[:7]}-self_test.py"), encoding="utf-8").read()  # noqa: E731
    got864 = extract(show864, "herdr-5799-repro-checklist", real)
    want("864: the runner's hash of its first failing check", (got864["kind"], got864["check"], got864["sha256"]) == ("statement", "every JSON detail appears in Markdown", "84153c55e1ea11187de965316b2ec366c9100ae96f83535c5e6fcff3e80433f5"), got864)
    want("864: unedited at the failing commit: kept", kept(show864, "herdr-5799-repro-checklist", got864, {"sha": "276e0708"}) is True)
    want("864: 948a4b6's test was edited to pass: another hash, not kept", kept(show864, "herdr-5799-repro-checklist", got864, {"sha": "948a4b67"}) is False)

    # Guard 453 on rows: the failing fixture first.
    worked = original
    row = {"id": "rp-864-t-herdr-5799-repro-checklist", "artifact": "herdr-5799-repro-checklist", "cause_code": "test-edit-green", "state": "RELEASED"}
    good = {**row, "originalAssertion": {"sha256": worked["sha256"], "ranAt": worked["ranAt"], "passed": True}}
    want("a test-edit row with no originalAssertion fails", len(row_problems(row, worked, True)) == 1, row_problems(row, worked, True))
    want("passed true while the test was edited to pass fails", any("test was edited" in p for p in row_problems(good, worked, False)), row_problems(good, worked, False))
    want("a stored hash that is not the runner's fails", any("is not the runner's" in p for p in row_problems({**good, "originalAssertion": {**good["originalAssertion"], "sha256": "0" * 64}}, worked, True)))
    want("unedited, the runner's hash, passed: no problem", row_problems(good, worked, True) == [], row_problems(good, worked, True))
    want("passed false on an edited test is honest: no problem", row_problems({**good, "originalAssertion": {**good["originalAssertion"], "passed": False}}, worked, False) == [])
    want("a test-edit row is read from its cause too", test_edit_row({"cause": "Closed on a runner pass that its own fix's test edit made green."}) and not test_edit_row({"cause_code": "step-failed"}))

    # The runner's history read end to end: a throwaway runner repository and agent clone.
    root = tempfile.mkdtemp(prefix="original-assertion-")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    run = lambda d, *a: subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, env=env, text=True).stdout.strip()  # noqa: E731
    agent, runner = os.path.join(root, "hivepunk-9"), os.path.join(root, "runner")
    for d in (agent, runner):
        os.makedirs(d)
        run(d, "init", "-q")
    os.makedirs(os.path.join(agent, "tools", "t"))
    shas = {}
    for label in ("fail", "loosened"):
        open(os.path.join(agent, "tools", "t", "self_test.py"), "w").write(files[label])
        run(agent, "add", "-A")
        run(agent, "commit", "-qm", label)
        shas[label] = run(agent, "rev-parse", "HEAD")
    os.makedirs(os.path.join(runner, "results", "hivepunk-9"))
    for label, result, at in (("fail", "failure", "2026-12-01T04:34:42Z"), ("loosened", "success", "2026-12-01T07:40:26Z")):
        json.dump({"tool": "t", "sha": shas[label], "at": at, "result": result, "file": "self_test.py", "tail": tail if result == "failure" else "--- 0 failure(s) ---"},
                  open(os.path.join(runner, "results", "hivepunk-9", "t.json"), "w"))
        run(runner, "add", "-A")
        run(runner, "commit", "-qm", label)
    recs = runner_records(runner, "hivepunk-9", "t")
    showg = lambda sha, path: git(agent, "show", f"{sha}:{path}")  # noqa: E731
    first = first_failing(recs, ts("2026-12-01T04:30:00Z"))
    got = extract(showg, "t", first) if first else None
    want("git: the first failing record and its hash", got is not None and got["sha256"] == original["sha256"] and got["commit"] == shas["fail"], got)
    want("git: the passing commit loosened the test: not kept", got is not None and kept(showg, "t", got, recs[-1]) is False)

    for line in bad:
        print("FAIL", line)
    print(f"original assertion self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["extract"] and len(argv) >= 3:
        clone, tool = argv[1], argv[2]
        runner = argv[argv.index("--runner") + 1] if "--runner" in argv else os.path.join(HERE, "..")
        recs = runner_records(runner, os.path.basename(os.path.normpath(clone)), tool)
        first = first_failing(recs)
        if not first:
            print(f"no failing runner record of {tool}", file=sys.stderr)
            return 2
        print(json.dumps(extract(lambda sha, path: git(clone, "show", f"{sha}:{path}"), tool, first), indent=2))
        return 0
    if argv[:1] == ["check"]:
        rest, health_dir = argv[1:], None
        if rest[:1] == ["--health-dir"] and len(rest) > 1:
            health_dir, rest = rest[1], rest[2:]
        if not rest:
            print(__doc__)
            return 2
        return check(rest, health_dir)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
