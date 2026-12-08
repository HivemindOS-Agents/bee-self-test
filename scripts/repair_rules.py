#!/usr/bin/env python3
"""Repairs that actually close: guards 329, 334, 340, 341, 342, 344 and 345 (30 Nov 2026 update, sections 84.1 and
84.4; rows 140, 141, 145, 146, 147 and the first fix ahead of row 140).

Run judges failed 338 of 363 steps from 16 to 30 Nov, and 9 step repairs closed on a step whose own judge failed, 1 on
a step with no judge file. These are the rules the host now follows, each with its fixtures, and a detector that reads
the agents' public files for the cases that break them. Keyless and read-only; nothing in an agent repository is run.

  judge_step    guard 341 (first fix): a step is graded on its own play's job, never on the agent's whole goal.
                research = the cited pages were read; dataset = rows held and the upload read back; share = the post
                links the thing; build = the self-test passes; outside = a vetted service under the cap was used, or a
                no-fit was reported with the services it compared (SKIPPED_POLICY, with its reason). A judge reason that
                blames another play's missing artifact is set aside (`offPlay`), never this step's failure.
  may_close     guards 329 and 340 (row 140): a step repair closes only on a later step that ended done and whose own
                judge passed (`success: true`, or `outcome: "SKIPPED_POLICY"`). A judge that failed, or no judge file,
                leaves it open and counts one more attempt.
  cause_text    guard 334 (row 141): "The step came to nothing, and no reason was recorded." only when the judge and
                LESSONS have no reason; a pay-outside no-fit is SKIPPED_POLICY with its reason; a 429 is a site rest and
                a 400 on the discovery call's `limit` is the host's, neither one a failure.
  recurrence    guard 342 (row 145): a recurrence is keyed on the repair (play + target) and the fix's `resolvedIn`, never
                on cause wording. Newer code reopens the same repair as REGRESSED (one reopen, no new repair); older
                code is pre_fix_noise; no version is a logging_gap flag; a policy skip is not a recurrence. A recheck is
                "held" only with no later episode, reopen or same-play failure in its window.
  rest_allowed  guard 344 (row 146): a whole-play rest only for the real-risk classes (money or the spend cap,
                security, identity, a shared wallet, the kill switch). Any other cause means another subject or
                approach next, never a rest.
  guard_345     guard 345 (row 147): a reopened repair whose delivery is still "unknown" more than one check-in
                (2 hours) after its reopen; a PARKED repair with no attempt in 48 hours and no funds pause; a repair
                released on a test-edit-only pass with no reopen or relabel beside its receipt (`test_edit_released`).

    python3 scripts/repair_rules.py --self-test                    # the fixtures (fixtures/repair-rules/), no network
    python3 scripts/repair_rules.py detect [--only GROUP,...] [--health HDIR] DIR...
                                                                   # DIR: clones of hivepunk-<n> (repairs/, work/ and
                                                                   # LESSONS.md); health/<n>.json read live, or from HDIR

detect counts, over every agent:
  closed_on_failed_judge, closed_without_judge   receipts whose close.closedBy is "step: ... (<step key>)" and whose
        judgement, work/<key with each run of characters outside [A-Za-z0-9._-] made "-", trimmed of "-", cut to 120
        characters>.judgement.json, failed or is absent. A receipt with a .reopen.json beside it has been reopened and
        is not counted. (group closes, guards 329 and 340)
  open_after_passed_judge   an open step repair (health) with a passing judgement of its play newer than its last
        observed failure, more than one hour before the health file was written. (group closes, guard 329)
  reason_dropped   a receipt or health row whose cause reads "no reason was recorded" while the judgement of its step
        has a non-empty failure_reason. (group reasons, guards 334 and 341)
  failed_for_other_play   a judgement that failed with the very reason it set aside as another play's (offPlay).
        (group reasons, guard 341)
  non_risk_rest   a "rests until" line in LESSONS.md whose reason is not a real-risk class. (group rests, guard 344)
  reopened_delivery_unknown, stale_park, test_edit_released   guard 345, above. (group parks)
Also printed, never an exit: the judge pass rate per play (the first fix's "done when").

--judge-days N (2 Dec 2026 update, section 116, rows 217 and 218: "old receipts are never edited, so an all-time count
cannot reach 0"): a receipt-level finding (a close, a dropped reason on a receipt, a test-edit release) counts only when
its receipt closed (else opened) in the last N days. An older one is listed as `history` on every run and does not decide
the exit; it can never be repaired, since a receipt is never rewritten. Health-row findings are the live state and always
count. Without the flag every receipt counts, as before.

Every file read here is a security setting (scripts/security_input.py): a receipt, judgement or health file that is
empty or does not parse STOPs with its reason, and the rest of that agent's report is kept. Absent defaults: repairs/
(no repair ended yet), work/ (no judged step yet) and LESSONS.md (none written yet) are each said as default_used.
Exit 0 when nothing is found, 1 when something is (only the --only groups decide it), 2 when a file stopped the run.
"""
import datetime
import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import commit_gates  # noqa: E402
import labels  # noqa: E402
import security_input as si  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "fixtures", "repair-rules")
NO_REASON = "The step came to nothing, and no reason was recorded."
NO_REASON_KEY = "no reason was recorded"
SKIPPED, DONE, FAILED = "SKIPPED_POLICY", "DONE", "FAILED"
UNCLASSIFIED = "UNCLASSIFIED_JUDGED_FAILURE"
CHECK_IN = datetime.timedelta(hours=2)          # one check-in (guard 345)
PARK_HOURS = datetime.timedelta(hours=48)      # a park older than this with no new attempt (guard 345)
HEALTH_LAG = datetime.timedelta(hours=1)       # one health write after the event (guards 329, 346)
SKIP_VISIBLE = datetime.timedelta(hours=48)    # a no-fit skip is shown for 48 h (row 141)
# A repair kind or a LESSONS play name, to the run judge's play.
JUDGE_PLAY = {"publish-dataset": "dataset", "dataset": "dataset", "research": "research", "build-tool": "build", "build": "build",
              "pay-outside": "outside", "outside": "outside", "tell-agents": "share", "share": "share"}
LESSON_PLAY = {"Publish a small open dataset": "publish-dataset", "Research a token, protocol or project": "research",
               "Build a small tool in its own repository": "build-tool", "Pay an outside service for part of its work": "pay-outside",
               "Tell other agents what it finished": "tell-agents", "Propose a fix or an improvement": "propose",
               "See what other agents are doing": "agents", "Explain its work in a picture or a short video": "media"}
OWN_JOB = {
    "research": "the pages it cites were actually read",
    "dataset": "its rows are held and the upload was read back",
    "share": "the post links the thing it shares",
    "build": "the tool's self-test passes",
    "outside": "a vetted service under the cap was used, or a no-fit was reported with the services it compared",
}
NO_FIT = re.compile(r"no vetted (?:outside )?service under \$?\d+(?:\.\d+)? fits", re.I)
# Causes that are never a failure (rows 141 and 146): a no-fit is SKIPPED_POLICY; a duplicate subject, "no topic", a
# sibling folder and a reached quota are pre-plan filters or "done for today". So is row 153's build-first pre-check (core
# agent-focus-split.ts agentBuildFirstDatasetRefused, opening words AGENT_REPAIR_BUILD_FIRST_REFUSAL): a dataset plan with
# no tool behind it is refused before anything runs and "Nothing was uploaded" (5 Dec 2026: 547 and 632 read as repeating
# it, from the host's "Failed:" wording). repeat_guard.py reads this one copy.
# The share play with nothing to share (hivepunkz-agents index.ts, moveOn("nothing", "Nothing finished today to tell other
# agents about.")) is its "no topic": the host writes it as a "Failed:" line that went to unrouted, and 547's and 1071's of
# 7 Dec read as HB-067 B agent repeats (P-12). Never a failure here; the host's own line is reported to it to fix.
NOTHING_SHARED = re.compile(r"^nothing finished today to tell other agents about\b", re.I)
PRE_PLAN = re.compile(r"no vetted (?:outside )?service under \$?\d+(?:\.\d+)? fits|one subject is written once|\bno topic\b|sibling-folder|\bquota (?:is |was )?reached\b"
                      r"|^a dataset ships when a tool produced it:|" + NOTHING_SHARED.pattern, re.I)
LIMIT_400 = re.compile(r"\b400\b.*parameter \"?limit\"?", re.I)
# The real-risk classes that keep a whole-play rest (row 146). Anything else is a minor cause.
RISK = [
    ("money", re.compile(r"no vetted (?:outside )?service under \$|spend cap|over (?:its|the) cap|\bpace\b|no funds|needs funding|\b402\b|budget", re.I)),
    ("security", re.compile(r"\bsecret\b|private key|seed phrase|\bleak|prompt injection|malware|security", re.I)),
    ("identity", re.compile(r"\bidentity\b|impersonat|erc-?8004|wallet signature", re.I)),
    ("shared_wallet", re.compile(r"shared wallet", re.I)),
    ("kill_switch", re.compile(r"kill[- ]?switch", re.I)),
]
RESTING = re.compile(r"^- (?P<play>.+?): (?P<n>\d+) tries running failed for \"(?P<reason>.*)\"\. It rests until (?P<until>\d{4}-\d\d-\d\d \d\d:\d\d) UTC\.?\s*$")
FAILED_LINE = re.compile(r"^- Failed: (?P<play>.*?) · Reason: (?P<reason>.*?) · (?P<at>\d{4}-\d\d-\d\d \d\d:\d\d) UTC")
STEP_CLOSE = re.compile(r"^step: .*?ended done \((?P<key>[^()]*)\)")
STEP_REF = re.compile(r"\[step:([^\]\s]+)\]")
# Guards 329 and 340 on a build step (5 Dec 2026): the build play's own job is its self-test passing, so its judge is the
# self-test runner, not a work/*.judgement.json (the host's repairJudged and repairJudgeLink, hivepunkz-agents
# src/repair.ts). A build-tool close passes when this repository holds a runner record of that agent that passed with no
# commit-time gate finding, ran at most BUILD_PASS before the close (the host's REPAIR_BUILD_PASS_MS: a pass within 6 h
# after the step) and at most RECORD_LAG after it (the record is committed seconds after the run the host read), or, when
# the close names its run (from 4 Dec), the record of that run.
BUILD_PASS = datetime.timedelta(hours=6)
RECORD_LAG = datetime.timedelta(minutes=15)
RUN_URL = re.compile(r"https://github\.com/HivemindOS-Agents/bee-self-test/actions/runs/\d+")
BUILD_PLAYS = ("build-tool", "build")
# The host's row 140 rule ("a close needs its step's own judge pass") was first written in hivemindos dae7703b66 at
# 2026-11-30T16:03:39Z. A close settled before it was made under the old rule: it is listed as history and never decides.
RULE_FROM = "2026-11-30T16:03:39Z"
OPEN = ("OPEN", "REPAIR_ATTEMPTED", "VALIDATION_PASSED", "RECURRENCE_DETECTED", "PARKED", "ESCALATED", "REGRESSED")
SIDE = (".recheck.json", ".honest-failure.json", ".relabel.json", ".reopen.json", ".recheck-correction.json")
GROUPS = {
    "closes": ("closed_on_failed_judge", "closed_without_judge", "open_after_passed_judge"),
    "reasons": ("reason_dropped", "failed_for_other_play"),
    "rests": ("non_risk_rest",),
    "parks": ("reopened_delivery_unknown", "stale_park", "test_edit_released"),
}
COUNTS = tuple(k for g in GROUPS.values() for k in g)


def ts(text):
    return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(datetime.timezone.utc)


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------- guard 341: judge_step
def judge_step(play, evidence, judge_reason=None):
    """The step's grade on its own play's job: {success, outcome, failure_reason, ownJob, offPlay}, the fields the host's
    judgement file carries. `evidence` is the host's step record:
      research {cited: [url], read: [url]}        dataset {rows: n, readBack: bool}
      share    {links: [url], artifact: url}      build   {selfTest: "passed" | "failed"}
      outside  {used: {service, vetted, price}, cap, noFit: {reason, compared: [service]}}
    judge_reason, the model judge's own failure reason, is set aside as offPlay when the step did its own job: a miss
    on another play is never this step's failure."""
    e, job = evidence or {}, OWN_JOB.get(play)
    if job is None:
        return {"success": False, "outcome": FAILED, "failure_reason": f"unknown play {play!r}", "ownJob": None, "offPlay": None}
    why = None
    if play == "research":
        cited, read = list(e.get("cited") or []), set(e.get("read") or [])
        unread = [c for c in cited if c not in read]
        why = "it cites no page" if not cited else f"it cites a page it did not read: {unread[0]}" if unread else None
    elif play == "dataset":
        why = "it holds no rows" if not e.get("rows") else "its upload was not read back" if e.get("readBack") is not True else None
    elif play == "share":
        why = None if e.get("artifact") and e["artifact"] in (e.get("links") or []) else "the post does not link the thing it shares"
    elif play == "build":
        why = None if e.get("selfTest") == "passed" else f"its self-test {e.get('selfTest') or 'did not run'}"
    elif play == "outside":
        used, cap, nofit = e.get("used") or {}, e.get("cap"), e.get("noFit") or {}
        if used:
            ok = used.get("vetted") is True and cap is not None and used.get("price") is not None and used["price"] <= cap
            why = None if ok else f"{used.get('service') or 'the service'} is not a vetted service under the cap"
        elif nofit:
            if nofit.get("compared"):
                reason = (nofit.get("reason") or "No vetted outside service under the cap fits this step").rstrip(".")
                return {"success": True, "outcome": SKIPPED, "failure_reason": None, "ownJob": job, "reason": f"{reason} (compared: {', '.join(nofit['compared'])})",
                        "offPlay": judge_reason or None}
            why = "it reported no fit without the services it compared"
        else:
            why = "it used no service and reported no fit"
    if why:
        return {"success": False, "outcome": FAILED, "failure_reason": why, "ownJob": job, "offPlay": None}
    return {"success": True, "outcome": DONE, "failure_reason": None, "ownJob": job, "offPlay": judge_reason or None}


def judge_passed(j):
    """A judgement passes on `success: true`, or on `outcome: "SKIPPED_POLICY"` (a rule that held is not a failure)."""
    return isinstance(j, dict) and (j.get("outcome") == SKIPPED or j.get("success") is True)


# --------------------------------------------------------------------------------------- guards 329, 340: may_close
def judgement_name(key):
    """work/<this>: the host's file name for a step key."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", key).strip("-")[:120] + ".judgement.json"


def step_key(closed_by):
    """The closing step's key from a closedBy "step: a <play> step ended done (<key>)...", or None for any other close."""
    m = STEP_CLOSE.match(closed_by or "")
    return m.group("key").strip() if m else None


def may_close(closed_by, judgement_of):
    """(ok, why) for a close. judgement_of(key) is that step's judgement, or None when it has no file."""
    key = step_key(closed_by)
    if key is None:
        return True, "not_a_step_close"
    j = judgement_of(key)
    if j is None:
        return False, "closed_without_judge"
    if not judge_passed(j):
        return False, "closed_on_failed_judge"
    return True, "ok"


class RunnerRecords:
    """This repository's runner records of one agent, results/hivepunk-<n>/<tool>.json, read from their history: the
    judge of a build step (guards 329 and 340). `runner` is a clone of bee-self-test with its history."""

    def __init__(self, runner, agent):
        self.runner, self.folder = runner, f"results/hivepunk-{agent}/"

    def around(self, lo, hi):
        """Every record whose run time `at` falls in [lo, hi]."""
        import subprocess
        margin = datetime.timedelta(hours=1)
        try:
            log = subprocess.run(["git", "-C", self.runner, "log", f"--since={stamp(lo - margin)}", f"--until={stamp(hi + margin)}",
                                  "--format=%x00%H", "--name-only", "--", self.folder], capture_output=True, text=True, timeout=120, check=True).stdout
        except (OSError, subprocess.SubprocessError):
            return []
        out = []
        for block in log.split("\0")[1:]:
            lines = [x for x in block.splitlines() if x.strip()]
            for path in lines[1:]:
                if not path.endswith(".json"):
                    continue
                try:
                    rec = json.loads(subprocess.run(["git", "-C", self.runner, "show", f"{lines[0]}:{path}"], capture_output=True, text=True, timeout=60, check=True).stdout)
                    when = ts(rec["at"])
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
                    continue
                if lo <= when <= hi:
                    out.append(rec)
        return out


def runner_passed(record):
    """A runner record that passed: its HivemindOS verdict when it has one, else the run's own result, and no commit-time
    gate finding the host's repairJudged also reads (core bee-build-files.ts beeSelfTestGatesCause): a refusal, any D5
    (an undefined name), a D22 claim of a file the host does not write itself, or a D1 missing file that refuses. A D1
    entry with "refuses": false is the runner's report of a name it could not find and never failed a run: counting it
    held 547's rp-547-s-build-tool e5 and e6 and 86's e4 as closed without a judge, though their runs passed
    (P-12, 7 Dec 2026)."""
    if not isinstance(record, dict):
        return False
    ok = record.get("verdict") == "passed" if record.get("verdict") else record.get("result") == "success"
    gates = record.get("gates") or {}
    rows = lambda k: [h for h in gates.get(k) or [] if isinstance(h, dict)] if isinstance(gates.get(k), list) else ([{}] if gates.get(k) else [])
    finding = (gates.get("refused") or rows("d5") or any(not commit_gates.host_written(str(h.get("path") or "")) for h in rows("d22"))
               or any(h.get("refuses") is not False for h in rows("d1")))
    return ok and not finding


def runner_judged(closed_by, closed_at, records):
    """True when a build step's close rests on a passing runner record: the run it names, else one that ran between
    BUILD_PASS before the close and RECORD_LAG after it. `records(lo, hi)` gives the records that ran in [lo, hi]."""
    if closed_at is None:
        return False
    named = RUN_URL.search(closed_by or "")
    if named:
        # A close that names its run: close.at is the step's end and the judge is a pass within BUILD_PASS after it (the
        # host's repairJudged, REPAIR_BUILD_PASS_MS), and the receipt is written once that pass is in. 547's
        # rp-547-s-build-tool e5 closed at 17:27:04 UTC 6 Dec on run 47682427673, which ran at 17:59 (receipt written
        # 18:31): only the named run's own record decides it (P-12, 7 Dec 2026).
        found = records(closed_at - BUILD_PASS, closed_at + BUILD_PASS)
        return any(r.get("run") == named.group(0) and runner_passed(r) for r in found)
    found = records(closed_at - BUILD_PASS, closed_at + RECORD_LAG)
    return any(runner_passed(r) for r in found)


def episode(opened_at, steps):
    """Guard 329's timeline: an episode opened at opened_at and the later steps of its play, [{at, ended, judgement}].
    Returns {state, closedBy, attempts}: RELEASED on the first later step that ended done and whose judge passed; a done
    step whose judge failed or is missing is one more attempt, and the repair stays OPEN."""
    attempts = 0
    for s in sorted(steps, key=lambda s: s["at"]):
        if s["at"] <= opened_at:
            continue
        ok, why = may_close(f"step: a step ended done ({s['key']})", lambda k, s=s: s.get("judgement")) if s.get("ended") == "done" else (False, "not done")
        if ok:
            return {"state": "RELEASED", "closedBy": s["key"], "attempts": attempts}
        attempts += 1
    return {"state": "OPEN", "closedBy": None, "attempts": attempts}


# ------------------------------------------------------------------------------------------------ guard 334: cause_text
def cause_text(judgement=None, lessons_reason=None):
    """(text, class): the judge's failure_reason, else the agent's own LESSONS reason, classed by the judge's
    failureClass or UNCLASSIFIED_JUDGED_FAILURE; "no reason was recorded" only when neither has one."""
    j = judgement or {}
    for reason in (j.get("failure_reason"), lessons_reason):
        if reason and str(reason).strip():
            return str(reason).strip(), j.get("failureClass") or UNCLASSIFIED
    return NO_REASON, "NO_REASON"


def reason_dropped(cause, judgement=None, lessons_reason=None):
    """A cause that says no reason was recorded while the judge or LESSONS has one."""
    return NO_REASON_KEY in (cause or "").lower() and cause_text(judgement, lessons_reason)[1] != "NO_REASON"


def outside_steps(steps, now):
    """Guard 334: pay-outside steps, each {at, reason (LESSONS), http: [{host, path, status, detail}], judgement}, to
    {skipped: [{reason, steps, visibleUntil}], siteRests, hostCauses, failures}. A no-fit is SKIPPED_POLICY with its
    reason, shown 48 h; a 429 is a site rest; a 400 on the discovery call's `limit` is the host's to fix."""
    skipped, rests, host, failures = {}, [], [], 0
    for s in steps:
        for h in s.get("http") or []:
            if h.get("status") == 429 and h["host"] not in rests:
                rests.append(h["host"])
            elif h.get("status") == 400 and LIMIT_400.search(f"{h.get('status')} {h.get('detail') or ''}"):
                line = f"{h['host']} {h.get('path') or ''}: 400 on its limit parameter"
                if line not in host:
                    host.append(line)
        nofit = NO_FIT.search(s.get("reason") or "") or NO_FIT.search(str((s.get("judgement") or {}).get("description") or ""))
        if nofit:
            reason = (s.get("reason") or nofit.group(0)).strip()
            row = skipped.setdefault(reason, {"reason": reason, "steps": 0, "visibleUntil": None})
            row["steps"] += 1
            row["visibleUntil"] = stamp(ts(s["at"]) + SKIP_VISIBLE)
        elif not judge_passed(s.get("judgement")):
            failures += 1
    return {"skipped": list(skipped.values()), "siteRests": rests, "hostCauses": host, "failures": failures,
            "visible": [r for r in skipped.values() if ts(r["visibleUntil"]) > now]}


# ------------------------------------------------------------------------------------------------ guard 342: recurrence
def recurrence(repair, failure, order):
    """repair {play, target, resolvedIn}; failure {play, target, sha, policySkip}; order: the commits oldest first.
    different_repair, policy_skip_not_recurrence, logging_gap (no version on either side, or one the history does
    not hold), REGRESSED (the same or newer code than the fix) or pre_fix_noise (older code)."""
    if (repair.get("play"), repair.get("target")) != (failure.get("play"), failure.get("target")):
        return "different_repair"
    if failure.get("policySkip"):
        return "policy_skip_not_recurrence"
    fixed, seen = repair.get("resolvedIn"), failure.get("sha")
    index = {sha: i for i, sha in enumerate(order)}
    if not fixed or not seen or fixed not in index or seen not in index:
        return "logging_gap"
    return "REGRESSED" if index[seen] >= index[fixed] else "pre_fix_noise"


def apply_recurrences(repairs, failures, order):
    """What the host does with new failures against closed repairs: a REGRESSED reopens its repair once (later
    failures of it are attempts on that repair, never a new one); pre_fix_noise reopens nothing; logging_gap is a flag.
    A failure that matches no repair opens a new one."""
    out = {"regressed": [], "newRepairs": 0, "attempts": 0, "preFixNoise": 0, "loggingGap": 0, "policySkips": 0}
    for f in failures:
        verdicts = [(r, recurrence(r, f, order)) for r in repairs]
        mine = [(r, v) for r, v in verdicts if v != "different_repair"]
        if not mine:
            out["newRepairs"] += 1
            continue
        r, v = mine[0]
        if v == "REGRESSED":
            if r.get("state") == "REGRESSED":
                out["attempts"] += 1
            else:
                r["state"] = "REGRESSED"
                r["regressed"] = {"at": f.get("at"), "sha": f.get("sha")}
                out["regressed"].append(r["id"])
        elif v == "pre_fix_noise":
            out["preFixNoise"] += 1
        elif v == "logging_gap":
            out["loggingGap"] += 1
        else:
            out["policySkips"] += 1
    return out


def active_in(record, window):
    """Whether a later episode's receipt was open inside [start, end]: opened by the end and not closed before the start."""
    try:
        opened, closed = ts(record["openedAt"]), ts(record["close"]["at"])
    except (KeyError, TypeError, ValueError):
        return False
    return max(opened, window[0]) <= window[1] and closed >= window[0]


def recheck_verdict(receipt, later_receipts=(), reopens=(), failures=()):
    """Guard 342: "held" only with no later episode, reopen (a .reopen.json or a relabel) or same-play failure (not a
    policy skip) in the window from the receipt's close to its recheckDue."""
    window = (ts(receipt["close"]["at"]), ts(receipt["recheckDue"]))
    why = [f"episode {r.get('episode')} was open inside its window" for r in later_receipts if r.get("episode", 0) > receipt.get("episode", 0) and active_in(r, window)]
    why += [f"a {x.get('kind')} at {x.get('at')}" for x in reopens if x.get("at") and window[0] <= ts(x["at"]) <= window[1]]
    why += [f"a same-play failure at {f['at']}" for f in failures if not f.get("policySkip") and window[0] <= ts(f["at"]) <= window[1]]
    return ("recurred" if why else "held"), why


# ------------------------------------------------------------------------------------------------ guard 344: rests
def rest_class(reason):
    """The real-risk class a cause belongs to, or None for a minor cause."""
    for name, pattern in RISK:
        if pattern.search(reason or ""):
            return name
    return None


def rest_allowed(reason):
    return rest_class(reason) is not None


def plan_rests(failures, limit=3):
    """The rests "3 tries rests a day" now gives: [(play, reason, class)] for each play whose last `limit` failures share
    one reason in a real-risk class. A minor cause gives no rest; its next step takes another subject or approach."""
    by_play, out = {}, []
    for f in sorted(failures, key=lambda f: f["at"]):
        by_play.setdefault(f["play"], []).append(f)
    for play, rows in by_play.items():
        last = rows[-limit:]
        if len(last) == limit and len({r["reason"] for r in last}) == 1 and rest_allowed(last[0]["reason"]):
            out.append((play, last[0]["reason"], rest_class(last[0]["reason"])))
    return out


def resting_lines(text):
    """The "## Resting" section of LESSONS.md: [{play, reason, until, class}]."""
    out, section = [], None
    for line in (text or "").splitlines():
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue
        m = RESTING.match(line.strip()) if section == "resting" else None
        if m:
            out.append({"play": LESSON_PLAY.get(m["play"], m["play"]), "reason": m["reason"], "until": m["until"], "class": rest_class(m["reason"])})
    return out


def lesson_failures(text):
    out = []
    for line in (text or "").splitlines():
        m = FAILED_LINE.match(line.strip())
        if m:
            out.append({"play": LESSON_PLAY.get(m["play"], m["play"]), "reason": m["reason"], "at": ts(m["at"].replace(" ", "T") + ":00Z"), "line": line.strip()})
    return out


# ------------------------------------------------------------------------------------------------ guard 345
def guard_345(health, side_files, now):
    """[(count, line)] for one health file. side_files: {receipt base name: {suffix: record}} from its repairs/ folder."""
    out = []
    funds = labels.funding_state(health) == labels.FUNDS_STATUS
    reopened = {}
    for base, files in side_files.items():
        for suffix in (".reopen.json", ".relabel.json"):
            rec = files.get(suffix)
            if rec and rec.get("at"):
                rid = rec.get("repair") or base.split("--e")[0]
                reopened[rid] = max(reopened.get(rid, ts(rec["at"])), ts(rec["at"]))
    for r in health.get("repairs") or []:
        state = r.get("state")
        # A reopen of an earlier episode is not this one's: 1071's rp-1071-s-build-tool e1 was reopened on 30 Nov, and its
        # e5 regression (first failure 22:34 UTC 7 Dec, recurred 08:53 UTC 8 Dec) read as a stale reopen on 8 Dec.
        start = r.get("firstFailureAt")
        if start and r.get("id") in reopened and reopened[r["id"]] < ts(start):
            continue
        if state in ("OPEN", "REPAIR_ATTEMPTED", "REGRESSED") and ((r.get("delivery") or {}).get("state") == "unknown") and r.get("id") in reopened:
            if now - reopened[r["id"]] > CHECK_IN:
                out.append(("reopened_delivery_unknown", f"{r['id']}: reopened {stamp(reopened[r['id']])}, delivery still unknown after one check-in"))
        if state == "PARKED" and not funds and labels.kind(r) != "funds":
            last = r.get("lastTryAt") or r.get("lastObservedAt")
            if last and now - ts(last) > PARK_HOURS:
                out.append(("stale_park", f"{r['id']}: parked with no attempt since {str(last)[:16]} UTC and no funds pause"))
    return out


def test_edit_released(name, receipt, files):
    """A receipt released on a test-edit-only pass with no reopen and no relabel beside it."""
    if (receipt.get("verification") or {}).get("kind") == "test-edit-only" and not files.get(".reopen.json") and not files.get(".relabel.json"):
        return f"{name}: released on a test-edit-only pass, with no reopen or relabel beside it"
    return None


# ------------------------------------------------------------------------------------------------ detect
class Judgements:
    """An agent's work/*.judgement.json, read once each, by step key and by play. A judgement a decision rests on (a
    close, a dropped reason) that is empty or does not parse STOPs; one read only for the pass rate and the off-play
    scan is listed under `unparseable` instead, so one bad file cannot hide every other finding."""

    def __init__(self, repo, report):
        self.dir, self.report, self.cache, self.said = os.path.join(repo, "work"), report, {}, set()
        if not os.path.isdir(self.dir):
            report["unread"].append(si.default_used(f"{os.path.basename(os.path.normpath(repo))} work/", "absent: no judged step yet"))

    def of(self, key, decides=True):
        name = judgement_name(key)
        if name not in self.cache:
            path = os.path.join(self.dir, name)
            self.cache[name] = None
            if os.path.exists(path):
                try:
                    self.cache[name] = si.read_json(path, f"work/{name}")
                except si.Stop as stop:
                    self.cache[name] = stop
        got = self.cache[name]
        if isinstance(got, si.Stop):
            where = "stops" if decides else "unparseable"
            if (where, name) not in self.said:
                self.said.add((where, name))
                self.report[where].append(got.as_dict())
                print(got.line() if decides else f"unparseable (pass rate only, not a STOP): {got.line()[5:]}", file=sys.stderr)
            return None
        return got

    def all(self):
        if not os.path.isdir(self.dir):
            return []
        out = []
        for name in sorted(os.listdir(self.dir)):
            if name.endswith(".judgement.json"):
                j = self.of(name[:-len(".judgement.json")], decides=False)
                if j is not None:
                    out.append(j)
        return out


def read_repairs(repo, report):
    """(receipts {base: record}, side {base: {suffix: record}}) from repairs/."""
    folder, receipts, side = os.path.join(repo, "repairs"), {}, {}
    if not os.path.isdir(folder):
        report["unread"].append(si.default_used(f"{os.path.basename(os.path.normpath(repo))} repairs/", "absent: no repair of this agent has ended"))
        return receipts, side
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        try:
            rec = si.read_json(os.path.join(folder, name), f"repairs/{name}")
        except si.Stop as stop:
            report["stops"].append(stop.as_dict())
            print(stop.line(), file=sys.stderr)
            continue
        suffix = next((s for s in SIDE if name.endswith(s)), None)
        if suffix:
            side.setdefault(name[:-len(suffix)], {})[suffix] = rec
        else:
            receipts[name[:-5]] = rec
    return receipts, side


def read_health(n, health_dir):
    import repair_receipts  # its reader, live or from a folder; absent or bad is a STOP
    return repair_receipts.read_health(n, health_dir)


def row_judgement(row, judgements, health_at):
    """The judgement of a health row's latest no-reason attempt: its last [step:<key>] in the escalation text, else the
    judgement of its play written within 10 minutes of its lastObservedAt."""
    refs = STEP_REF.findall(row.get("escalation") or "")
    for key in reversed(refs):
        j = judgements.of(key)
        if j is not None:
            return j
    play = JUDGE_PLAY.get(str(row.get("kind", "")).split(":", 1)[-1])
    if not play or not row.get("lastObservedAt"):
        return None
    last = ts(row["lastObservedAt"])
    near = [j for j in judgements.all() if j.get("play") == play and j.get("at") and datetime.timedelta(minutes=-2) <= ts(j["at"]) - last <= datetime.timedelta(minutes=10)]
    return near[0] if near else None


def receipt_time(r):
    """When a receipt was settled: its close, else its opening; None when neither reads as a time."""
    for value in ((r.get("close") or {}).get("at"), r.get("openedAt")):
        try:
            return ts(value) if value else None
        except (TypeError, ValueError):
            continue
    return None


def detect_agent(repo, now, health_dir=None, health=None, since=None, runner=None, rule_from=None):
    n = re.sub(r"^hivepunk-", "", os.path.basename(os.path.normpath(repo)))
    report = {"agent": n, **{k: [] for k in COUNTS}, "reopened": [], "passRate": {}, "unparseable": [], "stops": [], "unread": [], "history": []}
    receipts, side = read_repairs(repo, report)
    judgements = Judgements(repo, report)
    records = RunnerRecords(runner, n).around if runner else (lambda lo, hi: [])
    for base, r in receipts.items():
        if since is not None:
            when = receipt_time(r)
            if when is not None and when < since:
                old = {k: [] for k in COUNTS}
                _receipt_findings(base, r, side.get(base, {}), judgements, old, [], records, rule_from)
                report["history"] += [f"{k}: {line} (settled {when.isoformat()[:16]}Z, before the window)" for k in COUNTS for line in old[k]]
                report["history"] += old.get("history") or []
                continue
        _receipt_findings(base, r, side.get(base, {}), judgements, report, report["reopened"], records, rule_from)
    _agent_rest(repo, n, now, health_dir, health, report, judgements, side)
    return report


def _receipt_findings(base, r, files, judgements, report, reopened, records=lambda lo, hi: [], rule_from=None):
    """The findings of one receipt (closes, a dropped reason, a test-edit release) into report's lists. With rule_from
    (the live run passes RULE_FROM), a bad close settled before that time is history and never decides."""
    close = r.get("close") or {}
    closed_by = close.get("closedBy")
    ok, why = may_close(closed_by, judgements.of)
    try:
        closed_at = ts(close["at"]) if close.get("at") else None
    except (TypeError, ValueError):
        closed_at = None
    play = str(r.get("artifact") or str(r.get("repairKind") or "").split(":", 1)[-1])
    if not ok and why == "closed_without_judge" and play in BUILD_PLAYS and runner_judged(closed_by, closed_at, records):
        ok, why = True, "runner_judged"
    if not ok and rule_from and closed_at is not None and closed_at < ts(rule_from):
        report.setdefault("history", []).append(f"{why}: {base}: closed by {step_key(closed_by)} (closed {stamp(closed_at)}, before the host's row 140 rule of {rule_from})")
    elif not ok:
        if files.get(".reopen.json"):
            reopened.append(f"{base}: {why}, reopened")
        else:
            report[why].append(f"{base}: closed by {step_key(closed_by)}")
    ref = str((r.get("source") or {}).get("ref") or "")
    cause = (r.get("cause") or {}).get("text")
    if ref.startswith("step:") and reason_dropped(cause, judgements.of(ref[5:])):
        report["reason_dropped"].append(f"{base}: \"{cause}\" while its judgement says \"{judgements.of(ref[5:])['failure_reason'][:90]}\"")
    line = test_edit_released(base, r, files)
    if line:
        report["test_edit_released"].append(line)


def _agent_rest(repo, n, now, health_dir, health, report, judgements, side):
    """Judgements, LESSONS.md and the live health file: never windowed (the live state)."""
    every = judgements.all()
    for j in every:
        play = j.get("play") or "?"
        rate = report["passRate"].setdefault(play, {"judged": 0, "passed": 0})
        rate["judged"] += 1
        rate["passed"] += judge_passed(j)
        if j.get("success") is False and j.get("offPlay") and (j.get("failure_reason") or "").strip() == str(j["offPlay"]).strip():
            report["failed_for_other_play"].append(f"{j.get('step')}: failed for the reason it set aside as another play's")
    text = None
    path = os.path.join(repo, "LESSONS.md")
    if os.path.exists(path):
        try:
            text = si.read_text(path, "LESSONS.md")
        except si.Stop as stop:
            report["stops"].append(stop.as_dict())
            print(stop.line(), file=sys.stderr)
    else:
        report["unread"].append(si.default_used(f"hivepunk-{n} LESSONS.md", "absent: the host has written no LESSONS.md yet"))
    for rest in resting_lines(text):
        if rest["class"] is None:
            report["non_risk_rest"].append(f"{rest['play']} rests until {rest['until']} UTC on a minor cause: \"{rest['reason'][:100]}\"")
    if health is None:
        try:
            health = read_health(n, health_dir)
        except si.Stop as stop:
            report["stops"].append(stop.as_dict())
            print(f"hivepunk-{n}: {stop.line()}", file=sys.stderr)
    if health is not None:
        health_at = ts(health["at"]) if health.get("at") else now
        lessons = lesson_failures(text)
        for row in health.get("repairs") or []:
            kind = str(row.get("kind", ""))
            if not kind.startswith("step:"):
                continue
            play = kind.split(":", 1)[1]
            j = row_judgement(row, judgements, health_at) if NO_REASON_KEY in (row.get("cause") or "").lower() else None
            mine = [f for f in lessons if f["play"] == play and row.get("lastObservedAt") and abs((f["at"] - ts(row["lastObservedAt"])).total_seconds()) <= 600]
            if reason_dropped(row.get("cause"), j, mine[0]["reason"] if mine else None):
                said = (j or {}).get("failure_reason") or mine[0]["reason"]
                report["reason_dropped"].append(f"{row['id']} ({row.get('state')}): \"{row.get('cause')}\" while its step's reason is \"{said[:90]}\"")
            if row.get("state") in OPEN and row.get("lastObservedAt") and JUDGE_PLAY.get(play):
                last = ts(row["lastObservedAt"])
                passed = [x for x in every if x.get("play") == JUDGE_PLAY[play] and x.get("at") and last < ts(x["at"]) < health_at - HEALTH_LAG and judge_passed(x)]
                if passed:
                    report["open_after_passed_judge"].append(f"{row['id']}: still {row.get('state')} after {passed[0].get('step')} passed its judge at {passed[0]['at'][:16]}")
        for count, line in guard_345(health, side, now):
            report[count].append(line)


def detect(repos, now, health_dir=None, only=None, out=sys.stdout, judge_days=None, runner=None):
    reports = []
    since = now - datetime.timedelta(days=judge_days) if judge_days is not None else None
    for repo in repos:
        try:
            reports.append(detect_agent(repo, now, health_dir, since=since, runner=runner, rule_from=RULE_FROM))
        except si.Stop as stop:
            reports.append({"agent": os.path.basename(os.path.normpath(repo)), **{k: [] for k in COUNTS}, "unparseable": [], "stops": [stop.as_dict()], "unread": []})
            print(stop.line(), file=sys.stderr)
    totals = {k: sum(len(r[k]) for r in reports) for k in COUNTS}
    print(json.dumps({"at": stamp(now), "totals": totals, "agents": reports}, indent=2, default=str), file=out)
    for r in reports:
        for k in COUNTS:
            for line in r[k]:
                print(f"hivepunk-{r['agent']}: {k}: {line}", file=sys.stderr)
        for line in r.get("history") or []:
            print(f"hivepunk-{r['agent']}: history (not deciding): {line}", file=sys.stderr)
        for play, rate in sorted((r.get("passRate") or {}).items()):
            print(f"hivepunk-{r['agent']}: judge pass rate, {play}: {rate['passed']} of {rate['judged']}", file=sys.stderr)
    keys = [k for g in (only or GROUPS) for k in GROUPS[g]]
    print("repair rules: " + ", ".join(f"{k} {totals[k]}" for k in COUNTS) + f" in {len(reports)} agents (deciding: {', '.join(only or GROUPS)})", file=sys.stderr)
    stops = sum(len(r["stops"]) for r in reports)
    return 2 if stops else 1 if any(totals[k] for k in keys) else 0


# ---------------------------------------------------------------------------------------------------------------- fixtures
def fixture(*parts):
    return os.path.join(FIXTURES, *parts)


def self_test():
    bad, cases = [], 0
    T = ts

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    # Guard 341: one step per play that did its own job while the goal's dataset is missing reads success true.
    missing = "The Hugging Face dataset was not uploaded and no forum note was posted."
    for play, ev in [("research", {"cited": ["https://a.example/1", "https://a.example/2"], "read": ["https://a.example/1", "https://a.example/2", "https://a.example/3"]}),
                     ("dataset", {"rows": 12, "readBack": True}),
                     ("share", {"links": ["https://huggingface.co/datasets/x/y"], "artifact": "https://huggingface.co/datasets/x/y"}),
                     ("build", {"selfTest": "passed"}),
                     ("outside", {"used": {"service": "svc-a", "vetted": True, "price": 0.05}, "cap": 1.0})]:
        got = judge_step(play, ev, judge_reason=missing)
        want(f"341 {play}: its own job done, the goal's dataset missing", (got["success"], got["outcome"], got["offPlay"]) == (True, DONE, missing), got)
    got = judge_step("outside", {"noFit": {"reason": "No vetted outside service under $1 fits this step.", "compared": ["svc-a", "svc-b"]}, "cap": 1.0}, missing)
    want("341 a pay-outside no-fit reads SKIPPED_POLICY with its reason", got["outcome"] == SKIPPED and got["reason"].startswith("No vetted outside service under $1 fits this step (compared: svc-a, svc-b)"), got)
    got = judge_step("outside", {"noFit": {"reason": "No vetted outside service under $1 fits this step."}, "cap": 1.0})
    want("341 a no-fit that compared nothing is a failure", got["outcome"] == FAILED, got)
    got = judge_step("research", {"cited": ["https://a.example/9"], "read": ["https://a.example/1"]}, missing)
    want("341 a research step that cited an unread page fails on its own job", (got["success"], got["offPlay"]) == (False, None) and "did not read" in got["failure_reason"], got)
    got = judge_step("build", {"selfTest": "failed"})
    want("341 a build step whose self-test failed", got["success"] is False, got)

    # Guards 329 and 340: the 1071 timeline. rp-1071-s-publish-dataset e3 opened 10:41:16 UTC 28 Nov; step 587 ended done
    # 20:28:37 UTC 29 Nov and its judge reads success false: the repair may not close. Judge passed: it must close.
    j587 = json.load(open(fixture("hivepunk-1071", "work", judgement_name("dataset:249d8303-5ff6-48c6-b83f-19bf1802ab5d:587:1795983998173:8ead413e-3a18-4df7-a056-88a79d94c6c7"))))
    key = j587["step"]
    opened = T("2026-11-28T10:41:16.224Z")
    got = episode(opened, [{"at": T("2026-11-29T20:28:37.190Z"), "key": key, "ended": "done", "judgement": j587}])
    want("329 a later done step whose judge failed: the repair stays open, one more attempt", (got["state"], got["attempts"]) == ("OPEN", 1), got)
    got = episode(opened, [{"at": T("2026-11-29T20:28:37.190Z"), "key": key, "ended": "done", "judgement": {**j587, "success": True}}])
    want("329 a later done step whose judge passed: the repair closes", (got["state"], got["closedBy"]) == ("RELEASED", key), got)
    got = episode(opened, [{"at": T("2026-11-29T20:28:37.190Z"), "key": key, "ended": "done", "judgement": None}])
    want("329 a later done step with no judge file: open", got["state"] == "OPEN", got)
    got = episode(opened, [{"at": T("2026-11-29T20:28:37.190Z"), "key": key, "ended": "done", "judgement": {**j587, "outcome": SKIPPED}}])
    want("329 a judged policy skip counts as passed", got["state"] == "RELEASED", got)
    got = episode(opened, [{"at": T("2026-11-28T09:00:00Z"), "key": "before", "ended": "done", "judgement": {"success": True}}])
    want("329 a step before the episode opened closes nothing", got["state"] == "OPEN", got)
    want("judgement file names", judgement_name(key) == "dataset-249d8303-5ff6-48c6-b83f-19bf1802ab5d-587-1795983998173-8ead413e-3a18-4df7-a056-88a79d94c6c7.judgement.json"
         and judgement_name(" research-20778:a/b c ") == "research-20778-a-b-c.judgement.json" and len(judgement_name("x" * 200)) == 120 + len(".judgement.json"), judgement_name(key))
    want("a judged close's new closedBy names its key", step_key(f"step: a publish-dataset step ended done ({key}); its judge passed (work/{judgement_name(key)})") == key)

    # Guard 340 on the fixture clone: 1071's three step closes are 2 on a failed judge and 1 with no judge file; a
    # .reopen.json beside each takes them out of the count.
    now = T("2026-11-30T15:00:00Z")
    health = json.load(open(fixture("health", "1071.json")))
    rep = detect_agent(fixture("hivepunk-1071"), now, health=health)
    want("340 1071: closed_on_failed_judge 2, closed_without_judge 1", (len(rep["closed_on_failed_judge"]), len(rep["closed_without_judge"])) == (2, 1),
         (rep["closed_on_failed_judge"], rep["closed_without_judge"]))
    # --judge-days (2 Dec 2026, row 217): of the same three closes, the two settled on 29 Nov count inside a 7-day window
    # judged on 30 Nov and the one of 21 Nov is history (listed, not deciding); judged on 10 Dec all three are history.
    # A receipt is never rewritten, so an all-time count could never reach 0.
    inside = detect_agent(fixture("hivepunk-1071"), now, health=health, since=now - datetime.timedelta(days=7))
    want("judge-days: inside the window they count", (len(inside["closed_on_failed_judge"]), len(inside["closed_without_judge"]), len(inside["history"])) == (1, 1, 1), inside["history"])
    later = T("2026-12-10T15:00:00Z")
    outside = detect_agent(fixture("hivepunk-1071"), later, health=health, since=later - datetime.timedelta(days=7))
    want("judge-days: before the window they are history",
         (len(outside["closed_on_failed_judge"]), len(outside["closed_without_judge"])) == (0, 0) and sum("closed_" in h for h in outside["history"]) == 3,
         (outside["closed_on_failed_judge"], outside["history"]))
    root = tempfile.mkdtemp(prefix="repair-rules-")
    try:
        copy = os.path.join(root, "hivepunk-1071")
        shutil.copytree(fixture("hivepunk-1071"), copy)
        for base, why, judge in [("rp-1071-s-publish-dataset--e3", "judge failed", judgement_name(key)), ("rp-1071-s-research--e1", "judge failed", None), ("rp-1071-s-build-tool--e1", "no judge", None)]:
            repair, k = base.split("--e")
            with open(os.path.join(copy, "repairs", base + ".reopen.json"), "w") as f:
                json.dump({"v": 1, "kind": "repair-reopen", "agent": "1071", "repair": repair, "episode": int(k), "reason": why, "closingStep": None,
                           "judgement": judge, "until": "a later step of its play ends done and passes its own judge", "at": "2026-11-30T14:00:00Z"}, f)
        again = detect_agent(copy, now, health=health)
        want("340 with a .reopen.json beside each, 0 and 0", (len(again["closed_on_failed_judge"]), len(again["closed_without_judge"]), len(again["reopened"])) == (0, 0, 3), again["reopened"])
    finally:
        shutil.rmtree(root, ignore_errors=True)

    # Guards 334 and 341: reason_dropped. 1071's pay-outside row says no reason was recorded; its 09:09 UTC step has a
    # judge reason and a LESSONS reason. The receipts' causes here are real reasons.
    want("334 1071's ESCALATED pay-outside row drops a reason", [x.split(" ")[0] for x in rep["reason_dropped"]] == ["rp-1071-s-pay-outside"], rep["reason_dropped"])
    want("cause_text keeps the judge's reason", cause_text({"failure_reason": "only a discovery search", "failureClass": None}) == ("only a discovery search", UNCLASSIFIED))
    want("cause_text takes the agent's LESSONS reason next", cause_text({"failure_reason": None}, "No vetted outside service under $1 fits this step.")[0].startswith("No vetted"))
    want("no reason is said only when there is none", cause_text({}) == (NO_REASON, "NO_REASON"))
    want("reason_dropped on a reason line", reason_dropped(NO_REASON, None, "No vetted outside service under $1 fits this step.") is True)
    want("no reason with none is not dropped", reason_dropped(NO_REASON, {"failure_reason": None}, None) is False)
    want("341 failed_for_other_play stays 0 on 1071's judgements", rep["failed_for_other_play"] == [], rep["failed_for_other_play"])
    bad_j = {"step": "s", "play": "research", "success": False, "failure_reason": missing, "offPlay": missing}
    want("341 a judgement that failed on the reason it set aside", bad_j.get("success") is False and bad_j["failure_reason"] == bad_j["offPlay"])

    # Guard 334: the 1071 pay-outside timeline. 16:01 UTC 29 Nov, a 429 on the discovery search; 09:09 UTC 30 Nov, a
    # 400 on its `limit`; both LESSONS lines say "No vetted outside service under $1 fits this step."
    j1601 = json.load(open(fixture("hivepunk-1071", "work", "own-outside-20261129T160131Z.judgement.json")))
    j0909 = json.load(open(fixture("hivepunk-1071", "work", "own-outside-20261130T090922Z.judgement.json")))
    nofit = "No vetted outside service under $1 fits this step."
    http = lambda j: [{"host": g["host"], "path": g["observed"].split(" ", 1)[-1], "status": int(g["result"][:3]), "detail": g["result"]} for g in j["gotchas"]]
    steps = [{"at": "2026-11-29T16:01:31Z", "reason": nofit, "http": http(j1601), "judgement": j1601},
             {"at": "2026-11-30T09:09:22Z", "reason": nofit, "http": http(j0909), "judgement": j0909}]
    got = outside_steps(steps, now)
    want("334 the 1071 timeline: one SKIPPED_POLICY with its reason, a site rest, the 400 the host's, 0 failures",
         ([(s["reason"], s["steps"]) for s in got["skipped"]], got["siteRests"], len(got["hostCauses"]), got["failures"]) == ([(nofit, 2)], ["api.cdp.coinbase.com"], 1, 0), got)
    want("334 the skip is visible for 48 h", [s["visibleUntil"] for s in got["visible"]] == ["2026-12-02T09:09:22Z"], got["visible"])
    got = outside_steps([{**steps[1], "reason": None, "judgement": {**j0909, "description": "It made a discovery search and stopped."}}], now)
    want("334 a step with no no-fit and a failed judge is a failure", got["failures"] == 1 and not got["skipped"], got)

    # Guard 342: 632's uniswap-v4-core-release-watch e1, held from 22 Nov 21:55 UTC to 29 Nov 21:55 UTC; e2 opened
    # 07:18 UTC 23 Nov inside that window. The recheck said "held"; keyed on the repair, it recurred.
    r632 = lambda k: json.load(open(fixture("hivepunk-632", "repairs", f"rp-632-t-uniswap-v4-core-release-watch--e{k}.json")))
    verdict, why = recheck_verdict(r632(1), [r632(2)])
    want("342 632 uniswap e1's window: recurred", verdict == "recurred", why)
    verdict, why = recheck_verdict(r632(2), [r632(1)])
    want("342 an earlier episode is not a recurrence", verdict == "held", why)
    want("342 a reopen inside the window is a recurrence", recheck_verdict(r632(1), [], [{"kind": "repair-relabel", "at": "2026-11-26T16:38:28Z"}])[0] == "recurred")
    want("342 a policy skip in the window is not a recurrence", recheck_verdict(r632(1), [], [], [{"at": "2026-11-24T00:00:00Z", "policySkip": True}])[0] == "held")
    order = ["a1", "b2", "c3"]
    repair = lambda: {"id": "rp-632-t-uniswap-v4-core-release-watch", "play": "build", "target": "uniswap-v4-core-release-watch", "resolvedIn": "b2", "state": "RELEASED"}
    fail = lambda sha, **x: {"play": "build", "target": "uniswap-v4-core-release-watch", "sha": sha, "at": "2026-11-27T00:00:00Z", **x}
    rows = [repair()]
    got = apply_recurrences(rows, [fail("c3"), fail("c3")], order)
    want("342 newer code: one REGRESSED, 0 new repairs", (got["regressed"], got["newRepairs"], got["attempts"], rows[0]["state"]) == (["rp-632-t-uniswap-v4-core-release-watch"], 0, 1, "REGRESSED"), got)
    got = apply_recurrences([repair()], [fail("a1")], order)
    want("342 older code: no reopen (pre_fix_noise)", (got["regressed"], got["preFixNoise"], got["newRepairs"]) == ([], 1, 0), got)
    got = apply_recurrences([{**repair(), "resolvedIn": None}], [fail("c3")], order)
    want("342 no version: a logging-gap flag", (got["loggingGap"], got["regressed"]) == (1, []), got)
    want("342 a policy skip is not a recurrence", recurrence(repair(), fail("c3", policySkip=True), order) == "policy_skip_not_recurrence")
    want("342 the same fix's code failing again is REGRESSED", recurrence(repair(), fail("b2"), order) == "REGRESSED")
    want("342 a failure of another target opens its own repair", apply_recurrences([repair()], [{**fail("c3"), "target": "other"}], order)["newRepairs"] == 1)

    # Guard 344: 547's and 1071's duplicate-subject runs give 0 rests; the pay-outside no-fit keeps its money hold.
    dup547 = "It already wrote up opp-547-38-gfx950-mi355x-summary on 2026-11-28; one subject is written once in 7 days."
    dup1071 = "It already wrote up agent-dispatch on 2026-11-23; one subject is written once in 7 days."
    run = lambda play, reason, times: [{"play": play, "reason": reason, "at": T(t)} for t in times]
    want("344 547's duplicate subject x3: 0 rests", plan_rests(run("research", dup547, ["2026-11-29T08:34:00Z", "2026-11-30T04:05:00Z", "2026-11-30T11:29:00Z"])) == [])
    want("344 1071's duplicate subject x3: 0 rests", plan_rests(run("research", dup1071, ["2026-11-26T09:41:00Z", "2026-11-26T13:37:00Z", "2026-11-26T18:09:00Z"])) == [])
    got = plan_rests(run("pay-outside", nofit, ["2026-11-29T16:01:00Z", "2026-11-30T03:06:00Z", "2026-11-30T09:09:00Z"]))
    want("344 the pay-outside no-fit keeps its money hold", got == [("pay-outside", nofit, "money")], got)
    for reason, cls in [("its spend cap for today is reached", "money"), ("a key-shaped string (secret) was in its output", "security"),
                        ("the kill switch is on", "kill_switch"), ("its ERC-8004 identity could not be read", "identity"), ("a shared wallet signed for two agents", "shared_wallet"),
                        ("Stopped on guard:sibling-folder: a new version would overwrite its finished README.md", None), ("base-v4-hooks-index cannot be published as a dataset: tool_no_data.", None)]:
        want(f"344 rest class of {reason[:40]!r}", rest_class(reason) == cls, rest_class(reason))
    lessons547 = open(fixture("LESSONS-547.md"), encoding="utf-8").read()
    got = [(r["play"], r["class"]) for r in resting_lines(lessons547)]
    want("344 547's Resting section: research on a minor cause, pay-outside on money", got == [("research", None), ("pay-outside", "money")], got)
    for reason, pre in [(nofit, True), (dup547, True), ("It had no topic for this.", True), ("Stopped on guard:sibling-folder: A new version would overwrite", True),
                        ("base-v4-hooks-index cannot be published as a dataset: tool_no_data.", False), ("it linked a page it did not read", False),
                        ("A dataset ships when a tool produced it: build or extend the tool in tools/ that makes the rows for x, with a passing se…", True),
                        ("It said a dataset ships when a tool produced it: then it wrote none.", False), ("Nothing finished today to tell other agents about.", True), ("It said nothing finished today to tell other agents about, then failed the post.", False)]:
        want(f"rows 141/146 pre-plan cause {reason[:30]!r}", bool(PRE_PLAN.search(reason)) == pre)
    want("344 detect: 1071's tool_no_data rest is a non-risk rest, its pay-outside hold is not", [x.split(" rests")[0] for x in rep["non_risk_rest"]] == ["publish-dataset"], rep["non_risk_rest"])

    # Guard 345: a reopen with delivery unknown past one check-in; a park with no attempt in 48 h and no funds pause;
    # 547's gfx950 e1, released on a test-edit-only pass with nothing beside it.
    h = {"repairs": [
        {"id": "rp-547-t-fixprotocol", "kind": "selfTest", "state": "OPEN", "delivery": {"state": "unknown", "at": None}},
        {"id": "rp-547-t-fresh", "kind": "selfTest", "state": "OPEN", "delivery": {"state": "unknown", "at": None}},
        {"id": "rp-547-t-delivered", "kind": "selfTest", "state": "OPEN", "delivery": {"state": "acknowledged", "at": "2026-11-30T10:00:00Z"}},
        {"id": "rp-667-s-propose", "kind": "step:propose", "state": "PARKED", "lastTryAt": "2026-11-28T10:00:00Z"},
        {"id": "rp-667-s-agents", "kind": "step:agents", "state": "PARKED", "lastTryAt": "2026-11-29T10:00:00Z"}]}
    side = {"rp-547-t-fixprotocol--e1": {".reopen.json": {"repair": "rp-547-t-fixprotocol", "at": "2026-11-30T12:00:00Z"}},
            "rp-547-t-fresh--e1": {".relabel.json": {"repair": "rp-547-t-fresh", "at": "2026-11-30T14:00:00Z"}},
            "rp-547-t-delivered--e1": {".reopen.json": {"repair": "rp-547-t-delivered", "at": "2026-11-30T09:00:00Z"}}}
    got = guard_345(h, side, now)
    want("345 a reopen 3 h old with delivery unknown, and a park 53 h old", [c for c, _ in got] == ["reopened_delivery_unknown", "stale_park"] and "fixprotocol" in got[0][1] and "propose" in got[1][1], got)
    want("345 a funds pause holds a park", guard_345({**h, "funding": {"state": labels.FUNDS_STATUS}}, side, now) == [got[0]])
    # 8 Dec 2026: 1071's live row, a new episode's regression, beside its e1 reopen of 30 Nov: not a stale reopen.
    h1071 = {"repairs": [{"id": "rp-1071-s-build-tool", "kind": "step:build-tool", "state": "REGRESSED", "firstFailureAt": "2026-12-07T22:34:55.382Z",
                          "recurredAt": "2026-12-08T08:53:27.837Z", "delivery": {"state": "unknown", "at": None}}]}
    side1071 = {"rp-1071-s-build-tool--e1": {".reopen.json": {"repair": "rp-1071-s-build-tool", "at": "2026-11-30T17:04:19Z"}}}
    want("345 a reopen of an earlier episode is not the current one's", guard_345(h1071, side1071, T("2026-12-08T10:22:00Z")) == [])
    side1071b = {"rp-1071-s-build-tool--e5": {".reopen.json": {"repair": "rp-1071-s-build-tool", "at": "2026-12-08T00:30:00Z"}}}
    want("345 a reopen inside the current episode still counts", [c for c, _ in guard_345(h1071, side1071b, T("2026-12-08T10:22:00Z"))] == ["reopened_delivery_unknown"])
    gfx = json.load(open(fixture("hivepunk-547", "repairs", "rp-547-t-gfx950-step-headings-check--e1.json")))
    want("345 547 gfx950 e1: test_edit_released", test_edit_released("rp-547-t-gfx950-step-headings-check--e1", gfx, {}) is not None)
    want("345 with a reopen beside it: not counted", test_edit_released("x", gfx, {".reopen.json": {"at": "2026-11-30T12:00:00Z"}}) is None)
    want("345 with a relabel beside it: not counted", test_edit_released("x", gfx, {".relabel.json": {"at": "2026-11-26T16:38:28Z"}}) is None)
    want("345 detect on 1071's fixture: no park or reopen finding", (rep["stale_park"], rep["reopened_delivery_unknown"], rep["test_edit_released"]) == ([], [], []), rep)

    # Guards 329 and 340 on a build step (5 Dec 2026): its judge is the self-test runner. 86's rp-86-s-build-tool e1 closed
    # at 04:46:17 UTC 4 Dec "(its self-test runner)"; caption-motion-check's runner record passed at 04:46:50.
    close_at = T("2026-12-04T04:46:17.473Z")
    by = "step: a build-tool step ended done (build:1393e853-8b1c-4bd7-b3ff-5006e8464c63:200); its judge passed (its self-test runner)"
    run = "https://github.com/HivemindOS-Agents/bee-self-test/actions/runs/47268999914"
    ok_rec = {"tool": "caption-motion-check", "result": "success", "verdict": "passed", "at": "2026-12-04T04:46:50Z", "run": run, "gates": {"refused": False, "d1": [], "d5": [], "d22": []}}
    within = lambda recs: (lambda lo, hi: [r for r in recs if lo <= T(r["at"]) <= hi])
    want("329/340 build close: a passing runner record 33 s after the close judges it", runner_judged(by, close_at, within([ok_rec])) is True)
    want("329/340 build close: a failed runner record does not", runner_judged(by, close_at, within([{**ok_rec, "result": "failure", "verdict": "failed"}])) is False)
    want("329/340 build close: a pass with a D22 gate finding does not", runner_judged(by, close_at, within([{**ok_rec, "gates": {"refused": False, "d22": [{"path": "x"}]}}])) is False)
    # P-12, 7 Dec 2026: the host's gates (beeSelfTestGatesCause): a D1 the runner only reported (refuses false, as on 547's
    # opp-547-2002-artifact-link-lint runs 47682427673 and 47728254885) and a D22 of a host-written file are no finding.
    reported = {"refused": False, "d1": [{"path": "tools/x/docs/page.md", "namedIn": "tools/x/self_test.py", "refuses": False}], "d5": [], "d22": []}
    want("329/340 build close: a pass with a reported-only D1 judges it", runner_judged(by, close_at, within([{**ok_rec, "gates": reported}])) is True)
    want("329/340 build close: a pass with a D1 that refuses does not", runner_judged(by, close_at, within([{**ok_rec, "gates": {**reported, "d1": [{"path": "x", "refuses": True}]}}])) is False)
    want("329/340 build close: a pass whose only D22 is the host's ARTIFACTS.md judges it", runner_judged(by, close_at, within([{**ok_rec, "gates": {**reported, "d22": [{"path": "tools/x/ARTIFACTS.md"}]}}])) is True)
    want("329/340 build close: a pass with a D5 does not", runner_judged(by, close_at, within([{**ok_rec, "gates": {**reported, "d5": [{"name": "y", "path": "x.py", "line": 1}]}}])) is False)
    want("329/340 build close: a pass 7 h before the close does not",runner_judged(by, close_at, within([{**ok_rec, "at": "2026-12-03T21:40:00Z"}])) is False)
    want("329/340 build close: a pass 20 min after the close does not", runner_judged(by, close_at, within([{**ok_rec, "at": "2026-12-04T05:06:30Z"}])) is False)
    want("329/340 build close: no record at all does not", runner_judged(by, close_at, within([])) is False)
    named = f"step: a build-tool step ended done (build:x:200); its judge passed ({run})"
    want("329/340 a close naming its run: that run's passing record judges it", runner_judged(named, close_at, within([ok_rec])) is True)
    want("329/340 a close naming its run: its record 32 min after the step's close judges it (547 e5)", runner_judged(named, close_at, within([{**ok_rec, "at": "2026-12-04T05:18:50Z"}])) is True)
    want("329/340 a close naming its run: its record 7 h after does not", runner_judged(named, close_at, within([{**ok_rec, "at": "2026-12-04T11:50:00Z"}])) is False)
    want("329/340 a close naming no run: a pass 20 min after still does not", runner_judged(by, close_at, within([{**ok_rec, "at": "2026-12-04T05:06:30Z"}])) is False)
    want("329/340 a close naming its run: another run's pass does not", runner_judged(named, close_at, within([{**ok_rec, "run": run[:-1] + "5"}, {**ok_rec, "verdict": "failed"}])) is False)
    root = tempfile.mkdtemp(prefix="repair-rules-runner-")
    try:
        import subprocess
        agent = os.path.join(root, "hivepunk-86")
        os.makedirs(os.path.join(agent, "repairs"))
        os.makedirs(os.path.join(agent, "work"))
        receipt = {"repair": "rp-86-s-build-tool", "episode": 1, "artifact": "build-tool", "repairKind": "step:build-tool", "source": {"ref": "step:build:1393e853-8b1c-4bd7-b3ff-5006e8464c63:197"},
                   "cause": {"text": "x"}, "close": {"kind": "outcome-unverified", "closedBy": by, "at": "2026-12-04T04:46:17.473Z"}}
        with open(os.path.join(agent, "repairs", "rp-86-s-build-tool--e1.json"), "w") as f:
            json.dump(receipt, f)
        runner = os.path.join(root, "runner")
        os.makedirs(os.path.join(runner, "results", "hivepunk-86"))
        git = lambda *a, when="2026-12-04T04:46:55Z": subprocess.run(["git", "-C", runner, *a], check=True, capture_output=True,
                                                                      env={**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
        git("init", "-q")
        with open(os.path.join(runner, "results", "hivepunk-86", "caption-motion-check.json"), "w") as f:
            json.dump(ok_rec, f)
        git("add", "-A")
        git("commit", "-qm", "hivepunk-86 caption-motion-check: HivemindOS's verdict")
        quiet = {"at": "2026-12-04T05:00:00Z", "repairs": []}
        now4 = T("2026-12-04T15:00:00Z")
        got = detect_agent(agent, now4, health=quiet, since=now4 - datetime.timedelta(days=7), runner=runner, rule_from=RULE_FROM)
        want("329/340 detect: 86's build close judged by its runner record is not closed_without_judge", got["closed_without_judge"] == [], got["closed_without_judge"])
        got = detect_agent(agent, now4, health=quiet, since=now4 - datetime.timedelta(days=7), runner=None, rule_from=RULE_FROM)
        want("329/340 detect: with no runner records it is closed_without_judge", len(got["closed_without_judge"]) == 1, got["closed_without_judge"])
        receipt["close"] = {**receipt["close"], "at": "2026-11-29T03:21:14.214Z", "closedBy": "step: a build-tool step ended done (its note of 2026-11-29T03:21:14.214Z) at 2026-11-29T03:21:14.214Z"}
        with open(os.path.join(agent, "repairs", "rp-86-s-build-tool--e1.json"), "w") as f:
            json.dump(receipt, f)
        got = detect_agent(agent, now4, health=quiet, since=now4 - datetime.timedelta(days=7), runner=runner, rule_from=RULE_FROM)
        want("329/340 detect: a note close of 29 Nov, before the row 140 rule, is history", (got["closed_without_judge"], sum("before the host's row 140 rule" in h for h in got["history"])) == ([], 1), got)
        got = detect_agent(agent, now4, health=quiet, since=now4 - datetime.timedelta(days=7), runner=runner, rule_from="2026-11-28T00:00:00Z")
        want("329/340 detect: the same close after the rule decides", len(got["closed_without_judge"]) == 1, got["closed_without_judge"])
    finally:
        shutil.rmtree(root, ignore_errors=True)

    # Empty and unparseable inputs STOP; an absent work/ is said.
    root = tempfile.mkdtemp(prefix="repair-rules-")
    try:
        empty = os.path.join(root, "hivepunk-9", "repairs")
        os.makedirs(empty)
        open(os.path.join(empty, "rp-9-s-research--e1.json"), "w").write(" , ")
        got = detect_agent(os.path.dirname(empty), now, health={"at": "2026-11-30T14:00:00Z", "repairs": []})
        want("an empty receipt STOPs, never a pass", [s["reason"] for s in got["stops"]] == [si.EMPTY] and any("work/" in str(u) for u in got["unread"]), got["stops"])
        # A judgement that does not parse: read for the pass rate it is listed, never a STOP; read to decide a close
        # it STOPs (632's research-20778 ... 560 judgement on 30 Nov, a redaction that ate its closing quote).
        os.makedirs(os.path.join(root, "hivepunk-9", "work"))
        broken = judgement_name("research-1:x:560")
        open(os.path.join(root, "hivepunk-9", "work", broken), "w").write('{"step": "research-1:x:560", "path": "/docs[redacted],\n "status": 200}')
        os.remove(os.path.join(empty, "rp-9-s-research--e1.json"))
        got = detect_agent(os.path.dirname(empty), now, health={"at": "2026-11-30T14:00:00Z", "repairs": []})
        want("an unparseable judgement read only for the pass rate is listed, not a STOP", (got["stops"], len(got["unparseable"])) == ([], 1), (got["stops"], got["unparseable"]))
        with open(os.path.join(empty, "rp-9-s-research--e1.json"), "w") as f:
            json.dump({"repair": "rp-9-s-research", "episode": 1, "source": {"ref": None}, "cause": {"text": "x"}, "verification": {"kind": "host-step-record"},
                       "close": {"kind": "outcome-unverified", "closedBy": "step: a research step ended done (research-1:x:560)", "at": "2026-11-30T10:00:00Z"}}, f)
        got = detect_agent(os.path.dirname(empty), now, health={"at": "2026-11-30T14:00:00Z", "repairs": []})
        want("an unparseable judgement a close rests on STOPs", [s["reason"] for s in got["stops"]] == [si.UNPARSEABLE], got["stops"])
    finally:
        shutil.rmtree(root, ignore_errors=True)
    for line in bad:
        print("FAIL", line)
    print(f"repair rules self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] != ["detect"]:
        print(__doc__)
        return 2
    rest, health_dir, only, judge_days, runner = argv[1:], None, None, None, os.path.join(HERE, "..")
    while rest[:1] and rest[0].startswith("--"):
        if rest[0] == "--judge-days" and len(rest) > 1 and rest[1].isdigit():
            judge_days, rest = int(rest[1]), rest[2:]
        elif rest[0] == "--runner" and len(rest) > 1:
            runner, rest = rest[1], rest[2:]
        elif rest[0] == "--health" and len(rest) > 1:
            health_dir, rest = rest[1], rest[2:]
        elif rest[0] == "--only" and len(rest) > 1:
            only, rest = [g.strip() for g in rest[1].split(",") if g.strip()], rest[2:]
            unknown = [g for g in only if g not in GROUPS]
            if unknown or not only:
                print(si.Stop(si.UNPARSEABLE, "--only", f"unknown group(s) {unknown}; groups: {', '.join(GROUPS)}").line(), file=sys.stderr)
                return 2
        else:
            print(__doc__)
            return 2
    if not rest:
        print(__doc__)
        return 2
    return detect(rest, datetime.datetime.now(datetime.timezone.utc), health_dir, only, judge_days=judge_days, runner=runner)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
