#!/usr/bin/env python3
"""Self-healing repairs: guards 415, 416, 418, 419, 420, 421 and 422 (1 Dec 2026 dev update, section 103; rows 189 to
196, HB-130 to HB-137). The host closes repairs itself; this reads what it published and says where a file breaks the
rule. Keyless and read-only (a GITHUB_TOKEN, when set, only raises the contents API's rate limit). Guards 417 and 423
are fixtures in the host's own suite (hivemindos hivemind-os/src/shared/hive/tests/agent-repair-heal.test.ts and
agent-stop.test.ts); guard 417's health side is HB-062's and the closes detector's here.

  launch   guard 415 + 419: each health file's `launchHealth` agrees with the rule worked out again here (only a funds
           pause, a pause, or an open real-risk repair whose class is a defect blocks), and `reasons` names only defects
           (a policy-skip, test-edit-green, funding, external or host-cause row is never in it).
  folders  guard 416: an open step repair whose named tools/ folder is missing on the agent's main branch has an open
           build repair on that exact folder. The folder is the row's `namedFolder`, else the newest publish failure in
           LESSONS.md that names one.
  causes   guard 418: every health row, and every receipt or honest-failure row written from 2 Dec 2026, carries a
           `cause_code` from the table below with that code's sentence as its public cause.
  requeue  guard 420: an open test-edit row reopened over 2 h ago has a queued repair step or a later attempt.
  queue    guard 421 (report): a tools/ folder first committed while an older repair the agent could fix was open.
           Only folders first committed from QUEUE_FROM (1 Dec 2026, the day guard 421 was written) count: an agent
           repository's history is never rewritten, so a folder opened before the rule could never stop counting and
           the check could never pass (2 Dec 2026 update, section 116: never judge on a count that cannot fall).
  ages     guard 422: health/repair-ages.json lists every repair open over 24 h, and the newest health/weekly/ note
           is at most 8 days old.

    python3 scripts/repair_heal.py --self-test                       # fixtures (fixtures/repair-heal/), no network
    python3 scripts/repair_heal.py [--only GROUP,...] [--receipts DIR...] [--history DIR...]

The cause table is a copy of the host's (hivemindos core agent-repair.ts AGENT_REPAIR_CAUSE_TABLE and
AGENT_REPAIR_REAL_RISK). A drift shows here at once: every published row's code and sentence are read against it.
"""
import datetime
import glob
import json
import os
import re
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labels  # noqa: E402

AGENTS = ["547", "632", "1071", "86", "667"]
ORG = "HivemindOS-Agents"
RAW = "https://raw.githubusercontent.com/" + ORG + "/{repo}/main/{path}"
API = "https://api.github.com/repos/" + ORG + "/{repo}/contents/{path}?ref=main"
RECEIPTS_FROM = "2026-12-02"
QUEUE_FROM = "2026-12-01T00:00:00Z"

TABLE = {
    "selftest-assert-failed": ("defect", "A self-test assertion failed."),
    "selftest-missing-input": ("defect", "A self-test could not find a file or input it needs."),
    "source-fetch-failed": ("defect", "A required source fetch failed."),
    "named-folder-missing": ("defect", "The publish pre-check names a tools folder that is not on the branch."),
    "step-judge-failed": ("defect", "The step ended, and its own run judge failed it."),
    "step-failed": ("defect", "A step of this play failed."),
    "frozen-not-clean": ("defect", "Its frozen target's public page is not clean yet."),
    "lab-mismatch": ("defect", "The Evidence Lab's re-run or claim line does not match the tool's record."),
    "policy-skip-stuck": ("defect", "Policy skips went on for 48 hours with no step of the play ending done."),
    "policy-skip": ("policy", "The step was skipped under a recorded policy, with a reason."),
    "policy-block": ("policy", "A rule or permission refused the step, and the boundary is recorded."),
    "play-not-offered": ("policy", "The play is not offered now, so its repair waits."),
    "needs-funding": ("funding", "The play is paused because funds do not cover the next quote."),
    "service-unavailable": ("external", "An outside service did not answer; it is tried again later."),
    "publish-parked": ("external", "The same publish ask failed three times with one reason, so that ask is parked."),
    "test-edit-green": ("host-cause", "A runner pass was made by editing the test, so the earlier check still stands."),
    "host-record-gap": ("host-cause", "The host's record gave no reason for this failure; the gap is the host's."),
    "model-output": ("host-cause", "A model's answer was cut off, unreadable or degenerate; the host's to fix."),
    "runner-error": ("host-cause", "The self-test runner itself failed, not the tool."),
    # 4 Dec 2026: a target's build whose disclosure check read n/a or fail (core agent-opportunity-spotted.ts
    # agentSpottedDisclosureRepair names what to add; scripts/disclosure_check.py is the runner's check).
    "disclosure-missing": ("defect", "A target-class tool folder lacks its agent-app.json thirdParty or the exact disclosure at the top of its README."),
}
REAL_RISK = re.compile(r"spend|wallet|identity|security|preflight|deny|secret|credential|private.?key|payment|pay-guard|signer|drain", re.I)
RISK_FIELDS = ["kind", "id", "artifact", "step", "check", "subject", "topic", "cause", "failureClass"]
CLEAR_STATES = {"RELEASED", "CLOSED", "SKIPPED_POLICY"}
OPEN_STATES = {"OPEN", "REPAIR_ATTEMPTED", "VALIDATION_PASSED", "RECURRENCE_DETECTED", "REGRESSED"}
TOOLS = re.compile(r"\btools/([A-Za-z0-9][A-Za-z0-9._-]{0,79})")
H = 3600


def ts(text):
    try:
        return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def unresolved(row):
    state = row.get("state")
    if row.get("suspended") or state in CLEAR_STATES:
        return False
    return state in OPEN_STATES or (state in ("PARKED", "ESCALATED") and not row.get("closedBy"))


def row_class(row):
    code = row.get("cause_code")
    return TABLE[code][0] if code in TABLE else None


def funds_paused(doc):
    """Whether a health file says, in any of the ways the host writes it, that the agent is paused for funding (core
    agent-funds-hold.ts agentFundsHealth: status "needs_funding", reasons[0] "no_funds", label "paused: needs funding",
    and the `funding` block's state; a health-loop "paused" agent keeps status "paused" with the funding block beside
    it). Any one of them is enough: a file that says it in one place and not another is never read as clear."""
    funding = doc.get("funding") if isinstance(doc.get("funding"), dict) else {}
    return (doc.get("status") == labels.FUNDS_STATUS or funding.get("state") == labels.FUNDS_STATUS
            or str(doc.get("label") or "").strip().lower() == labels.FUNDS_LABEL or str(funding.get("label") or "").strip().lower() == labels.FUNDS_LABEL
            or any(labels.kind({"reason": r}) == "funds" for r in doc.get("reasons") or []))


def launch_rule(doc):
    """(clear, blocking ids) worked out again from the file's own rows. This is bee-self-test's roll-up of one health file
    (guard 415); guard 430 (2 Dec 2026 update, row 199): a funds pause never rolls up as clear, however it is written."""
    blocking = []
    if funds_paused(doc):
        blocking.append("needs_funding")
    if doc.get("status") == "paused":
        blocking.append("paused")
    for row in doc.get("repairs") or []:
        if not unresolved(row) and row.get("state") != "STUCK_AFTER_SKIPS":
            continue
        cls = row_class(row) or "defect"  # an unclassed row is a defect: a missed class never clears a real risk
        if cls == "defect" and REAL_RISK.search(" ".join(str(row.get(k) or "") for k in RISK_FIELDS)):
            blocking.append(row.get("id") or "unnamed")
    return not blocking, blocking


def check_launch(doc):
    out = []
    clear, blocking = launch_rule(doc)
    lh = doc.get("launchHealth")
    if not isinstance(lh, dict):
        out.append("no launchHealth block yet (HB-130 ships with the agents release that carries row 189)")
    elif bool(lh.get("clear")) != clear:
        out.append(f"launchHealth says clear={lh.get('clear')} but the rule says {clear} (blocking {blocking}) (guard 415)")
    rows = {r.get("id"): r for r in doc.get("repairs") or []}
    for rid in doc.get("reasons") or []:
        row = rows.get(rid)
        if row is None:
            continue
        if row.get("state") == "SKIPPED_POLICY" or row.get("cause_code") in ("policy-skip", "test-edit-green") or (row_class(row) not in (None, "defect")):
            out.append(f"{rid}: a {row.get('cause_code') or row.get('state')} row is named in reasons (guard 419)")
    return out


def named_folder(row, lessons):
    nf = row.get("namedFolder")
    if isinstance(nf, dict) and nf.get("tool"):
        return nf["tool"]
    play = str(row.get("kind") or "").split(":", 1)[-1]
    if play != "publish-dataset" or not lessons:
        return None
    for line in lessons.splitlines():  # newest first in LESSONS.md
        if line.startswith("- Failed: Publish a small open dataset"):
            for m in TOOLS.finditer(line):
                if m.group(1) != "self-launch":
                    return m.group(1).rstrip(".")
            return None
    return None


def check_folders(doc, lessons, exists):
    out = []
    rows = doc.get("repairs") or []
    for row in rows:
        if not str(row.get("kind") or "").startswith("step") or not unresolved(row):
            continue
        tool = named_folder(row, lessons)
        if not tool:
            continue
        on = (row.get("namedFolder") or {}).get("onBranch") if isinstance(row.get("namedFolder"), dict) else None
        if on is None:
            on = exists(tool)
        if on is not False:
            continue
        if not any(b.get("kind") == "selfTest" and b.get("artifact") == tool and unresolved(b) for b in rows):
            out.append(f"{row.get('id')}: names tools/{tool}/, missing on main, and no build repair on that folder is open (guard 416)")
    return out


def check_causes(doc, receipts=()):
    out = []
    for row in doc.get("repairs") or []:
        code = row.get("cause_code")
        if code not in TABLE:
            out.append(f"{row.get('id')}: cause_code {code!r} is not in the table (guard 418)")
        elif row.get("cause_line") != TABLE[code][1]:
            out.append(f"{row.get('id')}: its public cause is not the table's sentence for {code} (guard 418)")
    for name, rec in receipts:
        kind = rec.get("kind")
        at = (rec.get("close") or {}).get("at") if kind == "repair-receipt" else (rec.get("rounds") or [{}])[-1].get("at") if kind == "honest-failure" else None
        if kind not in ("repair-receipt", "honest-failure") or not at or str(at)[:10] < RECEIPTS_FROM or rec.get("backfilled"):
            continue
        code = rec.get("cause_code")
        if code not in TABLE or rec.get("cause_line") != TABLE[code][1]:
            out.append(f"{name}: public cause {code!r} is not a table code with its sentence (guard 418)")
        for r in rec.get("rounds") or []:
            if r.get("cause_code") not in TABLE or r.get("cause") != TABLE[r["cause_code"]][1]:
                out.append(f"{name}: round {r.get('round')} publishes a cause that is not a table sentence (guard 418)")
    return out


def check_requeue(doc, now):
    out = []
    for row in doc.get("repairs") or []:
        hold = row.get("testEditHold")
        if not isinstance(hold, dict) or row.get("state") not in OPEN_STATES:
            continue
        since, last = ts(hold.get("since")), ts(row.get("lastTryAt"))
        if since is None or (now - since).total_seconds() < 2 * H or hold.get("requeuedAt") or (last and last > since):
            continue
        out.append(f"{row.get('id')}: reopened on a test edit {int((now - since).total_seconds() // H)} h ago with no queued repair step and no attempt (guard 420)")
    if not any(isinstance(r.get("testEditHold"), dict) for r in doc.get("repairs") or []):
        for row in doc.get("repairs") or []:
            if row.get("state") in OPEN_STATES and re.search(r"its own fix's test edit made green", str(row.get("cause") or "")):
                out.append(f"{row.get('id')}: a test-edit reopen whose hold is not published (guard 420)")
    return out


def check_queue(doc, folders, since=None):
    out = []
    rows = doc.get("repairs") or []
    since = since if since is not None else ts(QUEUE_FROM)
    for tool, at in folders:
        if at < since:
            continue
        for r in rows:
            if r.get("artifact") == tool or r.get("parkedExternal") or r.get("suspended") or row_class(r) != "defect" or r.get("state") in ("PARKED", "ESCALATED", "SKIPPED_POLICY"):
                continue
            opened, closed = ts(r.get("firstFailureAt")), ts(r.get("closedAt"))
            if opened and opened < at and (closed is None or closed > at) and (r.get("state") in OPEN_STATES or closed):
                out.append(f"tools/{tool}/ opened {at.isoformat()[:16]}Z while {r.get('id')} was the agent's to fix (guard 421, report)")
                break
    return out


def check_ages(docs, ages, weekly_dates, now):
    out = []
    listed = {f"{r.get('agent')}:{r.get('id')}" for r in (ages or {}).get("rows") or []}
    for agent, doc in docs.items():
        for row in doc.get("repairs") or []:
            first = ts(row.get("firstFailureAt"))
            if (unresolved(row) or row.get("state") == "STUCK_AFTER_SKIPS") and first and (now - first).total_seconds() > 50 * H and f"{agent}:{row.get('id')}" not in listed:
                out.append(f"#{agent} {row.get('id')}: open {int((now - first).total_seconds() // H)} h and missing from health/repair-ages.json (guard 422)")
    newest = max(weekly_dates) if weekly_dates else None
    if newest is None:
        out.append("no health/weekly/ note (guard 422)")
    elif (now - newest).days > 8:
        out.append(f"the newest weekly repairs note is {(now - newest).days} days old (guard 422)")
    return out


def fetch(url, binary=False):
    headers = {"user-agent": "bee-self-test-repair-heal"}
    if "api.github.com" in url and os.environ.get("GITHUB_TOKEN"):
        headers["authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as r:
            body = r.read()
            return r.status, body if binary else body.decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, None


def folder_times(repo_dir):
    """Each tools/ folder's first commit time, from a history clone (no checkout needed)."""
    out = {}
    try:
        log = subprocess.run(["git", "-C", repo_dir, "log", "--reverse", "--diff-filter=A", "--name-only", "--format=@%ct", "--", "tools/"], capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    at = None
    for line in log.splitlines():
        if line.startswith("@"):
            at = datetime.datetime.fromtimestamp(int(line[1:]), datetime.timezone.utc)
        elif line.startswith("tools/") and at:
            tool = line.split("/")[1]
            out.setdefault(tool, at)
    return out


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    only, receipts_dirs, history_dirs, agents, i = None, [], [], [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--only":
            only = set(argv[i + 1].split(",")); i += 2; continue
        if a in ("--receipts", "--history"):
            j = i + 1
            while j < len(argv) and not argv[j].startswith("--"):
                (receipts_dirs if a == "--receipts" else history_dirs).append(argv[j]); j += 1
            i = j; continue
        agents.append(a); i += 1
    agents = agents or AGENTS
    now = datetime.datetime.now(datetime.timezone.utc)
    want = lambda g: only is None or g in only  # noqa: E731
    problems, docs, stop = [], {}, False
    for n in agents:
        status, text = fetch(RAW.format(repo="bee-scouts", path=f"health/{n}.json"))
        if status != 200 or text is None:
            print(f"#{n}: could not read health/{n}.json (HTTP {status})"); stop = True; continue
        docs[n] = json.loads(text)
    for n, doc in docs.items():
        mine = []
        if want("launch"):
            mine += check_launch(doc)
        if want("folders"):
            _s, lessons = fetch(RAW.format(repo=f"hivepunk-{n}", path="LESSONS.md"))
            cache = {}
            def exists(tool, n=n, cache=cache):
                if tool not in cache:
                    s, _b = fetch(API.format(repo=f"hivepunk-{n}", path=f"tools/{tool}"))
                    cache[tool] = True if s == 200 else False if s == 404 else None
                return cache[tool]
            mine += check_folders(doc, lessons or "", exists)
        if want("causes"):
            recs = []
            for d in receipts_dirs:
                if os.path.basename(d.rstrip("/")) == f"hivepunk-{n}":
                    for p in sorted(glob.glob(os.path.join(d, "repairs", "*.json"))):
                        try:
                            recs.append((os.path.relpath(p, d), json.load(open(p))))
                        except (OSError, ValueError):
                            pass
            mine += check_causes(doc, recs)
        if want("requeue"):
            mine += check_requeue(doc, now)
        if want("queue"):
            for d in history_dirs:
                if os.path.basename(d.rstrip("/")) == f"hivepunk-{n}":
                    mine += check_queue(doc, sorted(folder_times(d).items(), key=lambda kv: kv[1]))
        for p in mine:
            print(f"#{n}: {p}")
        problems += mine
    if want("ages"):
        s, text = fetch(RAW.format(repo="bee-scouts", path="health/repair-ages.json"))
        ages = json.loads(text) if s == 200 and text else None
        s2, listing = fetch(API.format(repo="bee-scouts", path="health/weekly"))
        dates = []
        for f in (json.loads(listing) if s2 == 200 and listing else []):
            m = re.match(r"^(\d{4}-\d\d-\d\d)\.md$", str(f.get("name") or ""))
            if m:
                dates.append(datetime.datetime.fromisoformat(m.group(1) + "T00:00:00+00:00"))
        for p in check_ages(docs, ages, dates, now):
            print(p); problems.append(p)
    print("repair_heal:", "PASS" if not problems and not stop else f"FAIL: {len(problems)} problem(s){' and an unread file' if stop else ''}")
    return 2 if stop else 1 if problems else 0


def fixture(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fixtures", "repair-heal", name)) as f:
        return json.load(f)


def self_test():
    now = ts("2026-12-01T14:11:07Z")
    passed = 0

    def want(label, ok, got=None):
        nonlocal passed
        assert ok, f"{label}: {got}"
        passed += 1

    live = fixture("health-2026-12-01.json")
    # Guard 415's rule on the 1 Dec files: 547, 632 and 1071 clear; 86 and 667 out on funds.
    for n in ("547", "632", "1071"):
        want(f"#{n} clear", launch_rule({**live["agents"][n], "repairs": [{**r, "cause_code": None} for r in live["agents"][n]["repairs"]]})[0])
    for n in ("86", "667"):
        want(f"#{n} needs funding", launch_rule(live["agents"][n])[1] == ["needs_funding"])
    # Guard 430 (row 199): a needs_funding health file never rolls up as clear. The first shape is exactly what core
    # agent-funds-hold.ts agentFundsHealth writes; the second is a health-loop "paused" agent with the funding block
    # beside it; the last three say it in one place only (a reason, the label, the block's label) and were read as clear
    # before 2 Dec 2026 (launch_rule then looked at status and funding.state only).
    block = {"state": "needs_funding", "label": "paused: needs funding", "since": "2026-11-22T00:16:58.208Z", "balance": 1200, "smallestQuote": 10000,
             "heldPlays": ["research"], "skips": 3, "refusals": 1, "resumedAt": None, "unit": "micro-USDC"}
    for label, doc in [
        ("agentFundsHealth's own shape", {"status": "needs_funding", "reasons": ["no_funds"], "label": "paused: needs funding", "repairs": [], "funding": block}),
        ("paused, with the funding block", {"status": "paused", "reasons": [], "repairs": [], "funding": block}),
        ("only reasons[0] no_funds", {"status": "ok", "reasons": ["no_funds"], "repairs": []}),
        ("only the label", {"status": "ok", "reasons": [], "label": "paused: needs funding", "repairs": []}),
        ("only the block's label", {"status": "ok", "reasons": [], "repairs": [], "funding": {"state": "ok", "label": "paused: needs funding"}}),
    ]:
        clear, blocking = launch_rule(doc)
        want(f"guard 430: {label} never rolls up as clear", not clear and "needs_funding" in blocking, (clear, blocking))
    want("guard 430: a funded file with a past pause stays clear", launch_rule({"status": "ok", "reasons": [], "repairs": [], "funding": {**block, "state": "ok", "label": None, "resumedAt": "2026-12-01T14:31:51.303Z"}})[0])
    spend = {"status": "repairing", "repairs": [{"id": "rp-1-t-spend-cap-check", "kind": "selfTest", "state": "OPEN", "cause": "FAIL: spend cap exceeded", "cause_code": "selftest-assert-failed", "cause_line": TABLE["selftest-assert-failed"][1]}], "reasons": ["rp-1-t-spend-cap-check"]}
    want("a real spend-cap repair blocks", launch_rule(spend) == (False, ["rp-1-t-spend-cap-check"]))
    want("a launchHealth that disagrees fails", len(check_launch({**spend, "launchHealth": {"clear": True}})) == 1)
    want("an agreeing one passes", check_launch({**spend, "launchHealth": {"clear": False}}) == [])
    # Guard 419: a policy-skip or test-edit row in reasons fails.
    skip_row = {"id": "rp-1-s-pay-outside", "state": "SKIPPED_POLICY", "cause_code": "policy-skip", "cause_line": TABLE["policy-skip"][1]}
    te_row = {"id": "rp-1-t-gfx", "kind": "selfTest", "state": "OPEN", "cause_code": "test-edit-green", "cause_line": TABLE["test-edit-green"][1]}
    want("guard 419", len(check_launch({"status": "repairing", "reasons": ["rp-1-s-pay-outside", "rp-1-t-gfx"], "repairs": [skip_row, te_row], "launchHealth": {"clear": True}})) == 2)
    # Guard 416 on 547's and 1071's LESSONS lines (commits 70900f7 and 83cd693): missing folder, no build repair.
    lessons547 = "- Failed: Publish a small open dataset · Reason: A dataset ships when a tool produced it: build or extend the tool in tools/ that makes the rows for Publish tools/opp-547-38-gfx950-mi355x-summary/ as a Hugging Face dataset under , with a passing se… · 2026-12-01 13:44 UTC"
    lessons1071 = "- Failed: Publish a small open dataset · Reason: A dataset ships when a tool produced it: build or extend the tool in tools/ that makes the rows for Build a small tool in tools/aqua-woofi-hook-gap-dataset/ (with passing self_test, with a passing se… · 2026-12-01 08:02 UTC"
    step = {"id": "rp-547-s-publish-dataset", "kind": "step:publish-dataset", "state": "ESCALATED", "closedBy": None}
    want("547 named folder missing fails", len(check_folders({"repairs": [step]}, lessons547, lambda t: False)) == 1)
    want("1071 named folder parsed", named_folder({**step, "id": "rp-1071-s-publish-dataset"}, lessons1071) == "aqua-woofi-hook-gap-dataset")
    build = {"id": "rp-547-t-opp-547-38-gfx950-mi355x-summary", "kind": "selfTest", "artifact": "opp-547-38-gfx950-mi355x-summary", "state": "OPEN"}
    want("with the build repair it passes", check_folders({"repairs": [step, build]}, lessons547, lambda t: False) == [])
    want("a folder on main needs none", check_folders({"repairs": [step]}, lessons547, lambda t: True) == [])
    # Guard 418: a raw output line in a receipt's public cause fails; the table's code and sentence pass.
    bad = ("repairs/rp-1071-t-avalanche--e2.honest-failure.json", {"kind": "honest-failure", "rounds": [{"round": 1, "at": "2026-12-02T01:00:00Z", "cause": "FAIL: address extracted from URL"}]})
    good = ("repairs/rp-1071-t-avalanche--e3.honest-failure.json", {"kind": "honest-failure", "cause_code": "selftest-assert-failed", "cause_line": TABLE["selftest-assert-failed"][1],
            "rounds": [{"round": 1, "at": "2026-12-02T01:00:00Z", "cause": TABLE["selftest-assert-failed"][1], "cause_code": "selftest-assert-failed"}]})
    old = ("repairs/x--e1.json", {"kind": "repair-receipt", "close": {"at": "2026-11-29T00:00:00Z"}, "cause": {"text": "FAIL: raw"}})
    want("guard 418 bad", len(check_causes({"repairs": []}, [bad])) == 2)
    want("guard 418 good and old", check_causes({"repairs": [skip_row, te_row]}, [good, old]) == [])
    want("guard 418 unknown code", len(check_causes({"repairs": [{"id": "a", "cause_code": "made-up"}]})) == 1)
    # Guard 420: a hold over 2 h with nothing queued fails; queued passes.
    hold = {"id": "rp-547-t-gfx950-step-headings-check", "state": "OPEN", "lastTryAt": "2026-11-30T18:55:45Z", "testEditHold": {"since": "2026-11-30T18:55:45Z", "requeuedAt": None}}
    want("guard 420 fails", len(check_requeue({"repairs": [hold]}, now)) == 1)
    want("guard 420 queued", check_requeue({"repairs": [{**hold, "testEditHold": {**hold["testEditHold"], "requeuedAt": "2026-11-30T21:00:00Z"}}]}, now) == [])
    want("guard 420 legacy test-edit row with no hold published", len(check_requeue({"repairs": [{"id": "x", "state": "OPEN", "cause": "Closed on a runner pass that its own fix's test edit made green (e3)."}]}, now)) == 1)
    # Guard 421 (report): a folder opened while an older defect waited.
    older = {"id": "rp-1-t-older", "artifact": "older", "state": "OPEN", "firstFailureAt": "2026-11-30T00:00:00Z", "cause_code": "selftest-assert-failed"}
    want("guard 421", len(check_queue({"repairs": [older]}, [("new-thing", ts("2026-12-01T00:00:00Z"))])) == 1)
    want("guard 421 earlier folder", check_queue({"repairs": [older]}, [("new-thing", ts("2026-11-29T00:00:00Z"))]) == [])
    older_nov = {**older, "firstFailureAt": "2026-11-16T00:00:00Z"}
    want("guard 421 a folder opened before the rule is history", check_queue({"repairs": [older_nov]}, [("new-thing", ts("2026-11-20T00:00:00Z"))]) == [])
    want("guard 421 a folder opened after the rule counts", len(check_queue({"repairs": [older_nov]}, [("new-thing", ts("2026-12-02T00:00:00Z"))])) == 1)
    # Guard 422: an old open repair missing from the age line, and a late weekly note.
    docs = {"547": {"repairs": [{"id": "rp-547-s-pay-outside", "state": "REPAIR_ATTEMPTED", "firstFailureAt": "2026-11-28T12:19:32Z"}]}}
    want("guard 422 missing", len(check_ages(docs, {"rows": []}, [ts("2026-11-30T00:00:00Z")], now)) == 1)
    want("guard 422 listed", check_ages(docs, {"rows": [{"agent": "547", "id": "rp-547-s-pay-outside"}]}, [ts("2026-11-30T00:00:00Z")], now) == [])
    want("guard 422 weekly late", len(check_ages({}, None, [ts("2026-11-20T00:00:00Z")], now)) == 1)
    print(f"self-test: {passed}/{passed} PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
