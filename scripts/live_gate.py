#!/usr/bin/env python3
"""One rule for every live read in this repository's workflows: report-only has a date, and a failure is never swallowed.

25 Nov 2026 update, row 41r1 (inside HB-087r1, with HB-074r1 and HB-083r1): host-checks.yml carried 17 lines that ended
in `|| echo "report-only, exit $?"`, so a live check could stay report-only for ever and nothing in the file said until
when. Now each live step runs through this script, which records the step's exit, and the job's last step gives one
verdict from shadow.json, the file that already holds each observing check's lifecycle (HB-067 A):

  exit 0                                        ok
  exit 2 or more (a STOP: an input that could not be read, or a security finding)   fails the run, always
  exit 1, the check not in shadow.json          fails the run: a check with no lifecycle is enforced
  exit 1, its lifecycle observing and today on or before its decideBy (or an extend's)   reported, does not fail
  exit 1, past that date with no decision       the outcome chosen in advance, its lifecycle's atDeadline (G-19, 22 Dec
                                                2026): enforce fails the run (the planned switch to blocking happens
                                                on the date: HB-074r1, HB-065's 28 Nov, L52's 30 Nov); drop is
                                                reported as dropped and does not fail. None set reads as enforce
  exit 1, decision enforce                      fails the run
  any exit, decision retired                    fails the run: a retired check no longer runs here
  an input recorded as unread                   fails the run (an agent repository that could not be cloned)
  no live step recorded at all                  fails the run

It is a CI rule: it fails a workflow run, which blocks the dev's merge and tells the team. It never stops an agent.

    python3 scripts/live_gate.py run ID -- COMMAND...    # run a live check; its output as it comes, its exit recorded
    python3 scripts/live_gate.py unread ID WHAT          # an input of check ID could not be read
    python3 scripts/live_gate.py verdict [--shadow shadow.json] [--today YYYY-MM-DD]
                                                         # also appends every failing and report-only check, each by its
                                                         # id, to $GITHUB_STEP_SUMMARY when it is set (HC-1, 11 Dec 2026:
                                                         # GitHub shows 10 annotations a step, and runs had 13 failing)
    python3 scripts/live_gate.py lint WORKFLOW.yml...    # see below
    python3 scripts/live_gate.py history [--since ISO]   # every shadow.json change since then: an enforced check moved
                                                         # back to report-only must add a decision line (P-12 guard);
                                                         # from 11 Dec 2026 (HC-1) a recorded enforce is never dropped,
                                                         # and a new entry's every reason names its check
    python3 scripts/live_gate.py --self-test

The record is $LIVE_GATE, else $RUNNER_TEMP/live-gate.jsonl. `run` exits 0 itself, so the live steps after it still say
where the agents stand; only `verdict` decides.

lint (required in CI) fails a workflow file that:
  - swallows a check's failure: `|| echo`, `|| true`, `|| :` or `|| exit 0` on a line that runs a script or a test,
    or `continue-on-error: true` anywhere (an exit captured with `|| code=$?` and then acted on is not swallowed);
  - uses an action by a tag or a branch: every `uses:` names a 40-hex commit SHA, with its version in a comment
    (HB-071 E, widened in the 23 Nov v4 update, section 6).
A line that does either on purpose carries the comment `# lint-allowed: <why>` and is listed in the lint's output,
never silently passed: rescore's re-run, whose REPRODUCED, DIFFERENT or UNABLE is the record it writes, and
skill-lift's download of a run's artifact, which is absent when the run made none and is then said in the next step.
"""
import datetime
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OBSERVING = ("prose", "in part", "partly", "observe", "shadow", "report-only")
# G-19 (22 Dec 2026): what a check past its decide-by date comes to when nobody decided, chosen while it still observes.
DEADLINE_OUTCOMES = ("enforce", "drop")
DEADLINE_DEFAULT = "enforce"
SHA_PIN = re.compile(r"^\s*-?\s*uses:\s*([^@\s]+)@([0-9a-f]{40})\s*(#.*)?$")
USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)")
SWALLOW = re.compile(r"\|\|\s*(?:echo\b|true\b|:(?:\s|$)|exit\s+0\b)")
RUNS_CHECK = re.compile(r"\bpython3?\s+(?:-I\s+)?(?:\S*scripts/|-m\s+unittest\b|\S*tests/)")
CONTINUE = re.compile(r"^\s*continue-on-error\s*:\s*(?!false\b)\S")
ALLOWED = re.compile(r"#\s*lint-allowed:\s*\S")


def ledger_path():
    return os.environ.get("LIVE_GATE") or os.path.join(os.environ.get("RUNNER_TEMP") or ".", "live-gate.jsonl")


def record(entry, path=None):
    with open(path or ledger_path(), "a", encoding="utf-8") as out:
        out.write(json.dumps(entry, sort_keys=True) + "\n")


def run(check, command, path=None):
    """Run COMMAND, its output straight through, and record its exit under CHECK."""
    if not command:
        print(f"live gate: {check}: no command", file=sys.stderr)
        record({"check": check, "exit": 2, "why": "no command"}, path)
        return 0
    try:
        code = subprocess.run(command).returncode
    except OSError as error:
        print(f"live gate: {check}: could not start: {error}", file=sys.stderr)
        code = 2
    record({"check": check, "exit": code}, path)
    print(f"live gate: {check}: exit {code} (recorded; the last step decides from shadow.json)")
    return 0


def day(text):
    return datetime.date.fromisoformat(str(text)[:10])


def lifecycles(shadow):
    return {c["id"]: c for c in shadow.get("checks") or [] if isinstance(c, dict) and c.get("id")}


def deadline_outcome(entry):
    """What this check or rule comes to on its decide-by date: its lifecycle's atDeadline, or the default. A word that
    is not one of the two reads as the default, which blocks."""
    chosen = ((entry or {}).get("lifecycle") or {}).get("atDeadline")
    return chosen if chosen in DEADLINE_OUTCOMES else DEADLINE_DEFAULT


def decide(check, code, entry, today):
    """(fails, why) for one recorded exit."""
    if code == 0:
        if entry and any(d.get("decision") == "retired" for d in entry.get("decisions") or []):
            return True, "retired in shadow.json, and still runs here: remove its step"
        return False, "ok"
    if code >= 2 or code < 0:
        return True, f"exit {code}: a STOP or a finding, which is never report-only"
    if entry is None:
        return True, "exit 1, and it has no lifecycle in shadow.json: a check with no decide-by date is enforced"
    decisions = entry.get("decisions") or []
    final = [d.get("decision") for d in decisions if d.get("decision") in ("enforce", "retired")]
    if final:
        return True, f"exit 1, and shadow.json records {final[-1]}"
    lc = entry.get("lifecycle") or {}
    extends = [d for d in decisions if d.get("decision") == "extend" and d.get("decideBy")]
    try:
        by = day(extends[-1]["decideBy"] if extends else lc["decideBy"])
    except (KeyError, ValueError, TypeError):
        return True, "exit 1, and its lifecycle has no readable decideBy"
    if lc.get("stage") not in OBSERVING:
        return True, f"exit 1, stage {lc.get('stage')!r} is not an observing stage"
    if today > by and deadline_outcome(entry) == "drop":
        return False, f"exit 1, dropped on its decide-by date {by}, as chosen in advance (atDeadline drop): remove its step and record retired"
    if today > by:
        return True, f"exit 1, past its decide-by date {by} with no decision: it blocks from that date (atDeadline enforce)"
    return False, f"exit 1, report-only until {by} ({entry.get('id')}, stage {lc.get('stage')})"


def verdict(entries, shadow, today):
    """(failures, reports) over the recorded entries."""
    known, fails, reports = lifecycles(shadow), [], []
    if not entries:
        return ["no live step recorded anything: nothing was read"], []
    for e in entries:
        check = str(e.get("check") or "")
        if "unread" in e:
            fails.append(f"{check}: could not read {e['unread']}")
            continue
        try:
            code = int(e.get("exit"))
        except (TypeError, ValueError):
            fails.append(f"{check}: an exit that is not a number ({e.get('exit')!r})")
            continue
        failed, why = decide(check, code, known.get(check), today)
        if failed:
            fails.append(f"{check}: {why}")
        elif code:
            reports.append(f"{check}: {why}")
    return fails, reports


def summary_text(fails, reports, job=None):
    """Markdown for $GITHUB_STEP_SUMMARY: every failing check and every report-only one, each on its own numbered line.
    HC-1 (11 Dec 2026, an outside review): GitHub shows at most 10 annotations a step, and the host-checks runs of 17:23
    and 23:33 UTC 10 Dec had 13 failing checks, so three were named nowhere a reader looks. The summary has no cap."""
    head = f"## Live gate{f' ({job})' if job else ''}: {len(fails)} failing, {len(reports)} report-only"
    out = [head, ""]
    if fails:
        out += [f"Failing ({len(fails)}), each blocks the run:", ""]
        out += [f"{n}. {line}" for n, line in enumerate(fails, 1)]
    else:
        out.append("Failing: none.")
    out.append("")
    if reports:
        out += [f"Report-only ({len(reports)}), each until its date in shadow.json:", ""]
        out += [f"{n}. {line}" for n, line in enumerate(reports, 1)]
        out.append("")
    return "\n".join(out) + "\n"


def write_summary(fails, reports, path=None, job=None):
    """Append the summary to $GITHUB_STEP_SUMMARY (or path); nothing when neither is set."""
    path = path or os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return False
    with open(path, "a", encoding="utf-8") as out:
        out.write(summary_text(fails, reports, job if job is not None else os.environ.get("GITHUB_JOB")))
    return True


def read_ledger(path):
    if not os.path.exists(path):
        return []
    out = []
    for n, line in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if line.strip():
            try:
                e = json.loads(line)
            except ValueError:
                e = {"check": f"line {n}", "exit": "unparseable"}
            out.append(e if isinstance(e, dict) else {"check": f"line {n}", "exit": "unparseable"})
    return out


def lint_text(name, text):
    """(problems, recorded) for one workflow file."""
    problems, recorded = [], []
    for n, raw in enumerate(text.splitlines(), 1):
        allowed = ALLOWED.search(raw)
        line = raw[:allowed.start()] if allowed else raw
        if CONTINUE.search(line) or (SWALLOW.search(line) and RUNS_CHECK.search(line)):
            if allowed:
                recorded.append(f"{name}:{n}: {raw.strip()[:200]}")
            elif CONTINUE.search(line):
                problems.append(f"{name}:{n}: continue-on-error swallows a step's failure")
            else:
                problems.append(f"{name}:{n}: a check's failure is swallowed: {raw.strip()[:160]}")
        used = USES.match(raw)
        if used and not used.group(1).startswith("./") and not SHA_PIN.match(raw):
            problems.append(f"{name}:{n}: action {used.group(1)} is not pinned to a full commit SHA (with its version in a comment)")
        elif used and SHA_PIN.match(raw) and not (SHA_PIN.match(raw).group(3) or "").strip("# "):
            problems.append(f"{name}:{n}: action {used.group(1)} is pinned with no version comment")
    return problems, recorded


# The guard on shadow.json itself (P-12, 7 Dec 2026): host-checks failed 32 runs in a row from 4 Dec while the way out
# that costs nothing was to move a failing enforced check back to report-only. A change that does so must carry the
# decision line HB-067 A asks for (decision, at, by, reason); `history` reads every change to shadow.json since --since.
STEP_ID = re.compile(r'live_gate\.py run "([^"]+)"')
LINE_FIELDS = ("decision", "at", "by", "reason")
DEMOTE_FIXTURES = os.path.join(HERE, "..", "fixtures", "live-gate-demote")
HISTORY_FROM = "2026-12-07T00:00:00Z"


def final_decision(entry):
    finals = [d.get("decision") for d in (entry or {}).get("decisions") or [] if isinstance(d, dict) and d.get("decision") in ("enforce", "retired")]
    return finals[-1] if finals else None


def enforced_ids(shadow, workflow_text):
    """The checks the gate enforces: a final enforce decision in shadow.json, or a live step with no lifecycle."""
    known = lifecycles(shadow)
    out = {cid for cid, entry in known.items() if final_decision(entry) == "enforce"}
    return out | {cid for cid in STEP_ID.findall(workflow_text or "") if cid not in known}


def is_line(d):
    return isinstance(d, dict) and all(str(d.get(k) or "").strip() for k in LINE_FIELDS)


def demoted(old_shadow, old_workflow, new_shadow):
    """[(id, why)] for each check the old state enforced that the new shadow.json no longer does, with no decision line
    added to it. A check dropped from shadow.json altogether is still enforced (unlisted), so it is not one."""
    old_known, new_known, out = lifecycles(old_shadow), lifecycles(new_shadow), []
    for cid in sorted(enforced_ids(old_shadow, old_workflow)):
        entry = new_known.get(cid)
        if entry is None or final_decision(entry) == "enforce":
            continue
        before = (old_known.get(cid) or {}).get("decisions") or []
        added = [d for d in entry.get("decisions") or [] if d not in before]
        if any(is_line(d) for d in added):
            continue
        out.append((cid, "an enforced check moved to " + (final_decision(entry) or (entry.get("lifecycle") or {}).get("stage") or "no stage")
                    + " with no decision line (decision, at, by and reason) added beside it"))
    return out


# HC-1 (11 Dec 2026, an outside review), two more rules on every shadow.json change from KEEP_FROM on:
#   - a recorded enforce is never dropped: each enforce decision line in the old file stays, word for word, in the new
#     one (the P-12 rule above let one go when a decision line was added beside it). To stop an enforced check, add a
#     retired line after the enforce, with its reason.
#   - a new entry names its check: every decision line on an entry the old file did not have gives a reason that names
#     the check, by its id or its designator ("guard 197", "HB-065", "B-08r1", "R3"), so a parked check can be found.
KEEP_FROM = "2026-12-11T00:00:00Z"
DESIGNATOR_WORDS = ("guard", "guards", "rule", "rules", "row", "rows", "id")


def designator(cid):
    """The short name a check goes by: its leading words that carry a number ("guard 197", "guards 329 340", "HB-067 G",
    "B-08r1", "ID 17 AU-10", "R3"); the whole id when it starts with none ("watchdog D-checks")."""
    words, out = str(cid).split(), []
    for i, w in enumerate(words):
        if any(ch.isdigit() for ch in w):
            out.append(w)
        elif not out and w.lower() in DESIGNATOR_WORDS and i + 1 < len(words) and any(ch.isdigit() for ch in words[i + 1]):
            out.append(w)
        elif out and re.fullmatch(r"[A-Z]", w):
            out.append(w)
            break
        else:
            break
    return " ".join(out) if out else str(cid)


def names_check(reason, cid):
    """True when a reason names the check: its whole id, or its designator as words of their own."""
    text = str(reason or "")
    if str(cid) in text:
        return True
    return bool(re.search(r"(?<![\w-])" + re.escape(designator(cid)) + r"(?![\w-])", text, re.I))


def entries(shadow):
    """{id: entry} over checks and rules: both carry decision lines."""
    out = {}
    for kind in ("checks", "rules"):
        for e in shadow.get(kind) or []:
            if isinstance(e, dict) and e.get("id"):
                out[f"{kind[:-1]} {e['id']}" if kind == "rules" else e["id"]] = e
    return out


def kept_and_named(old_shadow, new_shadow):
    """[(id, why)] for each HC-1 rule a change breaks: an enforce line dropped, or a new entry's reason that does not
    name its check."""
    old, new, out = entries(old_shadow), entries(new_shadow), []
    for key, entry in sorted(old.items()):
        cid = key[5:] if key.startswith("rule ") else key
        now = (new.get(key) or {}).get("decisions") or []
        for d in entry.get("decisions") or []:
            if isinstance(d, dict) and d.get("decision") == "enforce" and d not in now:
                out.append((cid, f"its recorded enforce of {d.get('at') or 'no date'} was dropped or rewritten: an enforce is never "
                                 "taken out; to stop the check, add a retired line after it with its reason"))
    for key, entry in sorted(new.items()):
        if key in old:
            continue
        cid = key[5:] if key.startswith("rule ") else key
        for d in entry.get("decisions") or []:
            if isinstance(d, dict) and not names_check(d.get("reason"), cid):
                out.append((cid, f"a new entry whose {d.get('decision') or 'decision'} reason does not name the check "
                                 f"(its id, or {designator(cid)!r})"))
    return out


def change_problems(old_shadow, old_workflow, new_shadow, keep=True):
    """Every problem of one shadow.json change: P-12's demotion rule, and with keep the HC-1 rules."""
    return demoted(old_shadow, old_workflow, new_shadow) + (kept_and_named(old_shadow, new_shadow) if keep else [])


def demote_fixtures(folder=DEMOTE_FIXTURES):
    """Every case of fixtures/live-gate-demote: [(name, problem)] for each one that does not come out as it says."""
    load = lambda name: json.load(open(os.path.join(folder, name), encoding="utf-8"))
    old, wf = load("old-shadow.json"), open(os.path.join(folder, "old-host-checks.yml"), encoding="utf-8").read()
    bad = []
    for case in load("cases.json")["cases"]:
        got = sorted({cid for cid, _ in change_problems(old, wf, load(case["new"]))})
        if got != case["fails"]:
            bad.append((case["new"], f"got {got}, want {case['fails']} ({case['why']})"))
    return bad, len(load("cases.json")["cases"])


def git_show(rev_path, cwd):
    try:
        return subprocess.run(["git", "show", rev_path], cwd=cwd, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None


def history(since=HISTORY_FROM, cwd=None):
    """[(commit, id, why)] over every commit since `since` that changed shadow.json, each against its parent. The HC-1
    rules hold for a commit made on or after KEEP_FROM; P-12's for every one."""
    cwd = cwd or os.path.join(HERE, "..")
    log = subprocess.run(["git", "log", f"--since={since}", "--format=%H %cI", "--", "shadow.json"], cwd=cwd, capture_output=True, text=True, check=True).stdout
    revs = [line.split(" ", 1) for line in log.splitlines() if line.strip()]
    keep_from = datetime.datetime.fromisoformat(KEEP_FROM.replace("Z", "+00:00"))
    out = []
    for rev, when in revs:
        try:
            keep = datetime.datetime.fromisoformat(when.strip()) >= keep_from
        except ValueError:
            keep = True
        old_text, new_text = git_show(f"{rev}^:shadow.json", cwd), git_show(f"{rev}:shadow.json", cwd)
        if old_text is None or new_text is None:
            continue
        try:
            old, new = json.loads(old_text), json.loads(new_text)
        except ValueError:
            out.append((rev[:10], "shadow.json", "does not parse"))
            continue
        wf = git_show(f"{rev}^:.github/workflows/host-checks.yml", cwd) or ""
        out += [(rev[:10], cid, why) for cid, why in change_problems(old, wf, new, keep)]
    return out, len(revs)


SELF_TEST_CASES = 36


def self_test():
    bad = []
    today = day("2026-11-26")
    shadow = {"checks": [
        {"id": "watching", "lifecycle": {"stage": "report-only", "since": "2026-11-23", "decideBy": "2026-11-30"}, "decisions": []},
        {"id": "past", "lifecycle": {"stage": "shadow", "since": "2026-11-12", "decideBy": "2026-11-25"}, "decisions": []},
        {"id": "extended", "lifecycle": {"stage": "shadow", "since": "2026-11-12", "decideBy": "2026-11-25"},
         "decisions": [{"decision": "extend", "at": "2026-11-25", "reason": "one more week of numbers", "decideBy": "2026-12-02"}]},
        {"id": "dropped", "lifecycle": {"stage": "shadow", "since": "2026-11-12", "decideBy": "2026-11-25", "atDeadline": "drop"}, "decisions": []},
        {"id": "due today", "lifecycle": {"stage": "shadow", "since": "2026-11-12", "decideBy": "2026-11-26", "atDeadline": "enforce"}, "decisions": []},
        {"id": "misspelt", "lifecycle": {"stage": "shadow", "since": "2026-11-12", "decideBy": "2026-11-25", "atDeadline": "dropp"}, "decisions": []},
        {"id": "enforced", "lifecycle": {"stage": "report-only", "since": "2026-11-20", "decideBy": "2026-11-30"}, "decisions": [{"decision": "enforce", "at": "2026-11-25"}]},
        {"id": "retired", "lifecycle": {"stage": "shadow", "since": "2026-11-20", "decideBy": "2026-11-30"}, "decisions": [{"decision": "retired", "at": "2026-11-25"}]},
    ]}
    known = lifecycles(shadow)
    for name, check, code, want in [
        ("a pass is a pass", "watching", 0, False),
        ("report-only before its date", "watching", 1, False),
        ("a STOP is never report-only", "watching", 2, True),
        ("past its date with no decision it blocks (HB-074r1)", "past", 1, True),
        ("past its date it is dropped when that was chosen in advance (G-19)", "dropped", 1, False),
        ("a dropped check's STOP still fails (G-19)", "dropped", 2, True),
        ("its outcome waits for the date to pass (G-19)", "due today", 1, False),
        ("an outcome that is not one of the two blocks (G-19)", "misspelt", 1, True),
        ("an extend with a new date keeps it report-only", "extended", 1, False),
        ("enforce blocks", "enforced", 1, True),
        ("a retired check that still runs fails", "retired", 0, True),
        ("a check with no lifecycle is enforced (41r1)", "unlisted", 1, True),
        ("a crash is not a pass", "watching", -9, True),
    ]:
        got, why = decide(check, code, known.get(check), today)
        if got != want:
            bad.append(f"{name}: got {got} ({why})")
    fails, reports = verdict([], shadow, today)
    if not fails:
        bad.append("nothing recorded must fail: nothing was read")
    fails, reports = verdict([{"check": "x", "unread": "hivepunk-547"}], shadow, today)
    if not fails:
        bad.append("an agent repository that could not be cloned must fail")
    fails, reports = verdict([{"check": "watching", "exit": 1}, {"check": "watching", "exit": 0}], shadow, today)
    if fails or len(reports) != 1:
        bad.append(f"one report-only finding is reported, not failed: {fails} {reports}")
    # The lint, on the shapes it must catch (every one of them was in host-checks.yml before 26 Nov 2026) and on the
    # shapes it must let through.
    sha = "11d5960a326750d5838078e36cf38b85af677262"
    for name, text, want in [
        ("|| echo report-only on a check", '          python3 scripts/opportunities_48h.py || echo "report-only, exit $?"\n', 1),
        ("|| true on a check", "          python3 scripts/verify_claims.py x --json y || true\n", 1),
        ("continue-on-error", "        continue-on-error: true\n", 1),
        ("an action by its tag", "      - uses: actions/checkout@v4\n", 1),
        ("a pin with no version comment", f"      - uses: actions/checkout@{sha}\n", 1),
        ("a pinned action with its version", f"      - uses: actions/checkout@{sha} # v4.4.0\n", 0),
        ("an exit captured and acted on", '          python3 scripts/source_match.py || code=$?\n', 0),
        ("a clone that may fail, not a check", '          git clone --quiet x y || echo "could not read x"\n', 0),
        ("nothing to commit is not a check", """          git commit -m "n: $(python3 -c 'print(1)')" || exit 0\n""", 0),
        ("a test run through unittest", "          python3 -m unittest discover -s tests || true\n", 1),
    ]:
        problems, _ = lint_text("fixture.yml", text)
        if len(problems) != want:
            bad.append(f"lint, {name}: {problems}")
    problems, recorded = lint_text("f.yml", "          python3 scripts/verify_claims.py x --json y || true  # lint-allowed: the result is the record\n"
                                   "        continue-on-error: true  # lint-allowed: absent when the run made none\n")
    if problems or len(recorded) != 2:
        bad.append(f"lint: a line marked lint-allowed is listed, not failed: {problems} {recorded}")
    problems, _ = lint_text("f.yml", "          python3 scripts/verify_claims.py x || true  # lint-allowed:\n")
    if len(problems) != 1:
        bad.append(f"lint: lint-allowed with no reason is not allowed: {problems}")
    # HC-1: the step summary names every failing check, past GitHub's 10 annotations a step.
    many = [f"guard {n}: exit 1, and shadow.json records enforce" for n in range(401, 414)]
    text = summary_text(many, ["B-36r goal lint: exit 1, report-only until 2026-12-18"], "fixtures")
    if sum(1 for line in text.splitlines() if re.match(r"\d+\. guard 4\d\d: ", line)) != 13 or "13 failing, 1 report-only" not in text:
        bad.append(f"summary: 13 failing checks must be 13 numbered lines: {text}")
    for cid, want in [("guard 197 progress stalls and siblings", "guard 197"), ("guards 329 340 repair_rules closes", "guards 329 340"),
                      ("HB-067 B repeat_guard", "HB-067 B"), ("B-08r1 commit_gates sweep", "B-08r1"), ("R3", "R3"),
                      ("ID 17 AU-10 anchor_senders", "ID 17 AU-10"), ("watchdog D-checks", "watchdog D-checks")]:
        if designator(cid) != want:
            bad.append(f"designator of {cid!r}: got {designator(cid)!r}, want {want!r}")
    demote_bad, demote_cases = demote_fixtures()
    bad += [f"shadow.json guard, {name}: {why}" for name, why in demote_bad]
    total = SELF_TEST_CASES + demote_cases
    for line in bad:
        print("FAIL:", line)
    print(f"live gate self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["run"] and len(argv) >= 2:
        rest = argv[2:]
        if rest[:1] == ["--"]:
            rest = rest[1:]
        return run(argv[1], rest)
    if argv[:1] == ["unread"] and len(argv) == 3:
        record({"check": argv[1], "unread": argv[2]})
        print(f"live gate: {argv[1]}: could not read {argv[2]} (recorded; it fails the run at its last step)", file=sys.stderr)
        return 0
    if argv[:1] == ["verdict"]:
        shadow_path, today = os.path.join(HERE, "..", "shadow.json"), datetime.datetime.now(datetime.timezone.utc).date()
        rest = argv[1:]
        while rest:
            if rest[0] == "--shadow" and len(rest) > 1:
                shadow_path, rest = rest[1], rest[2:]
            elif rest[0] == "--today" and len(rest) > 1:
                today, rest = day(rest[1]), rest[2:]
            else:
                print(__doc__)
                return 2
        try:
            shadow = json.load(open(shadow_path, encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"STOP unparseable_security_setting: {shadow_path}: {error}", file=sys.stderr)
            return 2
        fails, reports = verdict(read_ledger(ledger_path()), shadow, today)
        for line in reports:
            print(f"::warning title=report-only::{line}")
        for line in fails:
            print(f"::error title=live gate::{line}")
        write_summary(fails, reports)
        print(f"live gate: {len(fails)} failing, {len(reports)} report-only (each with its date in shadow.json)")
        return 1 if fails else 0
    if argv[:1] == ["history"]:
        since = argv[2] if argv[1:2] == ["--since"] and len(argv) > 2 else HISTORY_FROM
        found, read = history(since)
        for rev, cid, why in found:
            print(f"::error title=shadow.json guard::{rev}: {cid}: {why}")
        print(f"shadow.json guard: {read} change(s) since {since}, {len(found)} problem(s): an enforced check moved back with no decision "
              f"line, or from {KEEP_FROM[:10]} a recorded enforce dropped or a new entry's reason that does not name its check")
        return 1 if found else 0
    if argv[:1] == ["lint"] and len(argv) > 1:
        problems, recorded = [], []
        for path in argv[1:]:
            p, r = lint_text(os.path.relpath(path), open(path, encoding="utf-8").read())
            problems += p
            recorded += r
        for line in recorded:
            print(f"outcome recorded on purpose: {line}")
        for line in problems:
            print(f"FAIL: {line}")
        print(f"workflow lint: {len(problems)} problems in {len(argv) - 1} files")
        return 1 if problems else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
