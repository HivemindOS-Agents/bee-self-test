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
  closes   guard 454 (2 Dec 2026 update row 220, 3 Dec add-on, Q196): a repair row closed after the guard's ship time
           (scripts/guard_ship_times.json; none there and the group refuses to run) closed on one of three things, and
           its id or sha resolves: a later same-play passing judge, a recorded policy skip with a non-empty compared
           list, or the runner's base-commit check. The host's closedRecord kinds map onto them (CLOSE_KINDS below):
             judge        judge         the one work/*.judgement.json in the agent's history whose name holds the
                                        ref (a URL's last part; a ref that names several files does not resolve), its
                                        play the row's and `success` true; a ref that is a runner run URL is read as
                                        that runner record
             runner       judge         a runner record of the row's tool (results/<repo>/<tool>.json here) whose
                                        `run` or `sha` is the ref, passed, and later than the row's first failure
             base-check   base commit   the same, and the record ran the base commit's check (check_from "base")
             skip         policy skip   a non-empty `compared` list on the close or on the judgement file it names
             publication, other, anything else: refused. A frozen page read back clean and a Lab re-run are not one of
                                        the three; the host closes them through a judge record.
           A test-edit row (cause_code test-edit-green, or an originalAssertion) closes only with
           originalAssertion.passed true: false or missing keeps it open (Q196).

    python3 scripts/repair_heal.py --self-test                       # fixtures (fixtures/repair-heal/), no network
    python3 scripts/repair_heal.py [--only GROUP,...] [--receipts DIR...] [--history DIR...]
    python3 scripts/repair_heal.py --only closes --history DIR... [--runner DIR] [--since ISO]   # --since: a survey only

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
import guard_ship  # noqa: E402
import labels  # noqa: E402

AGENTS = ["547", "632", "1071", "86", "667"]
ORG = "HivemindOS-Agents"
RAW = "https://raw.githubusercontent.com/" + ORG + "/{repo}/main/{path}"
API = "https://api.github.com/repos/" + ORG + "/{repo}/contents/{path}?ref=main"
RECEIPTS_FROM = "2026-12-02"
QUEUE_FROM = "2026-12-01T00:00:00Z"

TABLE = {
    "selftest-assert-failed": ("defect", "A self-test assertion failed."),
    "selftest-offline-list": ("defect", "The tool uses something outside the offline list."),
    "selftest-turned-down": ("defect", "Its changed self-test was reviewed and turned down."),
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


def open_since(row):
    """When the repair became open this time: its first failure, or the later moment it regressed or was reopened after
    a close (core agent-repair.ts `regressed.at`, `reopened.at`). A row closed at the day's 06:00 age line and regressed
    after it keeps its old firstFailureAt; until 15 Dec 2026 guard 422 counted its 50 h from that, and failed on 1071's
    rp-1071-s-build-tool 30 minutes after it regressed (7 Dec first failure, closed 12 Dec, regressed 14 Dec 20:17)."""
    times = [ts(row.get("firstFailureAt"))] + [ts((row.get(k) or {}).get("at")) for k in ("regressed", "reopened") if isinstance(row.get(k), dict)]
    times = [t for t in times if t]
    return max(times) if times else None


def check_ages(docs, ages, weekly_dates, now):
    out = []
    listed = {f"{r.get('agent')}:{r.get('id')}" for r in (ages or {}).get("rows") or []}
    for agent, doc in docs.items():
        for row in doc.get("repairs") or []:
            first, since = ts(row.get("firstFailureAt")), open_since(row)
            if (unresolved(row) or row.get("state") == "STUCK_AFTER_SKIPS") and first and since and (now - since).total_seconds() > 50 * H and f"{agent}:{row.get('id')}" not in listed:
                out.append(f"#{agent} {row.get('id')}: open {int((now - first).total_seconds() // H)} h and missing from health/repair-ages.json (guard 422)")
    newest = max(weekly_dates) if weekly_dates else None
    if newest is None:
        out.append("no health/weekly/ note (guard 422)")
    elif (now - newest).days > 8:
        out.append(f"the newest weekly repairs note is {(now - newest).days} days old (guard 422)")
    return out


CLOSE_KINDS = {"judge": "judge", "runner": "judge", "base-check": "base commit", "skip": "policy skip",
               "policy skip": "policy skip", "base commit": "base commit"}
CLOSED_STATES = {"RELEASED", "CLOSED"}
TEST_EDIT = re.compile(r"test edit made (?:it )?green|its own fix's test edit", re.I)
RUN_URL = re.compile(r"^https://github\.com/[\w.-]+/bee-self-test/actions/runs/\d+$")


def close_record(row):
    """The close as a dict {kind, ref, ...}: closedBy when the host writes it as one (Q196's shape), else closedRecord."""
    for key in ("closedBy", "closedRecord"):
        if isinstance(row.get(key), dict):
            return row[key]
    return None


def is_closed(row):
    return row.get("state") in CLOSED_STATES or bool(row.get("closedBy")) or isinstance(row.get("closedRecord"), dict)


def row_play(row):
    kind = str(row.get("kind") or "")
    if kind.startswith("step:"):
        return kind[5:]
    m = re.match(r"^rp-\d+-s-(.+)$", str(row.get("id") or ""))
    return m.group(1) if m else None


def check_closes(doc, since, resolver, repo):
    """Guard 454 on one health file. resolver.judgement(repo, ref) -> judgement dict or None; resolver.record(repo, tool,
    ref) -> runner record or None."""
    out = []
    for row in doc.get("repairs") or []:
        if not isinstance(row, dict) or not is_closed(row):
            continue
        when = ts(row.get("closedAt")) or ts(row.get("lastObservedAt"))
        if when is None or when < since:
            continue
        rid = row.get("id") or "unnamed"
        rec = close_record(row) or {}
        kind = rec.get("kind")
        ref = rec.get("ref") or rec.get("judgeId") or rec.get("sha")
        canon = CLOSE_KINDS.get(kind)
        oa = row.get("originalAssertion")
        if row.get("cause_code") == "test-edit-green" or TEST_EDIT.search(str(row.get("cause") or "")) or isinstance(oa, dict):
            if not isinstance(oa, dict) or oa.get("passed") is not True:
                out.append(f"{rid}: closed, but its test was edited and originalAssertion.passed is {'missing' if not isinstance(oa, dict) or 'passed' not in oa else repr(oa.get('passed'))}: it stays open (Q196)")
        if canon is None:
            out.append(f"{rid}: closed by {kind!r}, which is not a judge, a policy skip or a base commit: refused")
            continue
        if canon == "policy skip":
            judged = resolver.judgement(repo, ref) if ref else None
            judged = judged if isinstance(judged, dict) else None
            compared = rec.get("compared") if rec.get("compared") is not None else (judged or {}).get("compared")
            if not isinstance(compared, list) or not compared:
                out.append(f"{rid}: closed on a policy skip with no compared list: an empty-list skip is not a close")
            elif not judged:
                out.append(f"{rid}: closed on a policy skip whose judgement {ref!r} does not resolve")
            continue
        if not ref:
            out.append(f"{rid}: closed by {kind!r} with no id or sha to resolve")
            continue
        if kind == "judge" and not RUN_URL.match(str(ref)):
            judged = resolver.judgement(repo, ref)
            if isinstance(judged, int):
                out.append(f"{rid}: closed by judge {ref!r}, which names {judged} judgement files: an id that does not name one does not resolve")
            elif not judged:
                out.append(f"{rid}: closed by judge {ref!r}, which names no judgement file in the agent's history")
            elif judged.get("success") is not True or (row_play(row) and judged.get("play") != row_play(row)):
                out.append(f"{rid}: closed by judge {ref!r}, which is not a passing judge of play {row_play(row)!r} (play {judged.get('play')!r}, success {judged.get('success')!r})")
            continue
        record = resolver.record(repo, str(row.get("artifact") or ""), ref)
        first = ts(row.get("firstFailureAt"))
        if not record:
            out.append(f"{rid}: closed by {kind} {ref!r}, which is no runner record of {row.get('artifact')!r}")
        elif record.get("verdict", "passed" if record.get("result") == "success" else "failed") != "passed":
            out.append(f"{rid}: closed by {kind} {ref!r}, whose runner record did not pass")
        elif first and ts(record.get("at")) and ts(record.get("at")) <= first:
            out.append(f"{rid}: closed by {kind} {ref!r}, a runner record from before the row's first failure")
        elif canon == "base commit" and (record.get("verified_by") or {}).get("check_from") != "base":
            out.append(f"{rid}: closed by base-check {ref!r}, whose runner record did not run the base commit's check")
    return out


class Resolver:
    """Ids and shas looked up in public history: an agent's work/*.judgement.json files (a history clone, blobless is
    fine) and this repository's runner records."""

    def __init__(self, history_dirs, runner):
        self.history = {os.path.basename(d.rstrip("/")): d for d in history_dirs}
        self.runner, self.names, self.records = runner, {}, {}

    def _git(self, repo_dir, *args):
        return subprocess.run(["git", "-C", repo_dir, *args], capture_output=True, text=True, timeout=180, check=True).stdout

    def judgement(self, repo, ref):
        """The judgement file the ref names, None when it names none, or the count when it names more than one."""
        d = self.history.get(repo)
        if not d or not ref:
            return None
        ref = re.sub(r"(\.judgement)?\.json$", "", str(ref).rstrip("/").rsplit("/", 1)[-1])
        if repo not in self.names:
            seen, at = {}, None
            for line in self._git(d, "log", "--format=@%H", "--name-only", "--diff-filter=AM", "--", "work/").splitlines():
                if line.startswith("@"):
                    at = line[1:]
                elif line.endswith(".judgement.json") and line not in seen:
                    seen[line] = at
            self.names[repo] = seen
        hits = [(path, commit) for path, commit in self.names[repo].items() if ref in os.path.basename(path)]
        if len(hits) != 1:
            return len(hits) or None
        try:
            return json.loads(self._git(d, "show", f"{hits[0][1]}:{hits[0][0]}"))
        except (subprocess.SubprocessError, ValueError):
            return None

    def record(self, repo, tool, ref):
        key = (repo, tool)
        if key not in self.records:
            import original_assertion  # the runner-record reader guard 453 uses
            self.records[key] = original_assertion.runner_records(self.runner, repo, tool)
        ref = str(ref)
        for rec in reversed(self.records[key]):
            if rec.get("run") == ref or (len(ref) >= 7 and re.fullmatch(r"[0-9a-f]+", ref) and str(rec.get("sha") or "").startswith(ref)):
                return rec
        if RUN_URL.match(ref):
            # A step row (build-tool) names no tool: the run URL is looked up in every runner record of the agent.
            for line in self._git(self.runner, "log", "--format=@%H", "--name-only", f"-S{ref}", "--", f"results/{repo}/").splitlines():
                if line.startswith("@"):
                    commit = line[1:]
                elif line.endswith(".json"):
                    try:
                        rec = json.loads(self._git(self.runner, "show", f"{commit}:{line}"))
                    except (subprocess.SubprocessError, ValueError):
                        continue
                    if isinstance(rec, dict) and rec.get("run") == ref:
                        return rec
        return None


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
    runner, since = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."), None
    while i < len(argv):
        a = argv[i]
        if a == "--only":
            only = set(argv[i + 1].split(",")); i += 2; continue
        if a in ("--runner", "--since"):
            if a == "--runner":
                runner = argv[i + 1]
            else:
                since = ts(argv[i + 1])
            i += 2; continue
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
    if want("closes") and since is None:
        try:
            since = guard_ship.ship_time("454")
        except guard_ship.NoShipTime as error:
            print(f"STOP {error}")
            return 2
    resolver = Resolver(history_dirs, runner)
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
        if want("closes"):
            try:
                mine += check_closes(doc, since, resolver, f"hivepunk-{n}")
            except (OSError, subprocess.SubprocessError) as error:
                print(f"#{n}: could not read the agent's history to resolve its closes ({error.__class__.__name__})"); stop = True
        for p in mine:
            print(f"#{n}: {p}")
        problems += mine
    if want("ages"):
        s, text = fetch(RAW.format(repo="bee-scouts", path="health/repair-ages.json"))
        ages = json.loads(text) if s == 200 and text else None
        s2, listing = fetch(API.format(repo="bee-scouts", path="health/weekly"))
        if s2 != 200 or not listing:
            # 4 Dec 2026: an unauthenticated listing came back 403 (rate limit) and read as "no weekly note"; an unread
            # listing is an unread input, never a missing note.
            print(f"could not read bee-scouts health/weekly/ (HTTP {s2}): the weekly note was not checked"); stop = True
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
    # 1071's rp-1071-s-build-tool: first failure 7 Dec, closed 12 Dec (so absent from the 14 Dec 06:00 age line),
    # regressed 14 Dec 20:17. Read at 20:47 it is no finding; still missing three days after it regressed, it is one.
    reg = {"1071": {"repairs": [{"id": "rp-1071-s-build-tool", "state": "REGRESSED", "firstFailureAt": "2026-12-07T22:34:55.382Z", "closedBy": None,
                                 "regressed": {"at": "2026-12-14T20:17:19.362Z"}, "recurredAt": "2026-12-14T20:17:19.362Z"}]}}
    weekly = [ts("2026-12-12T00:00:00Z")]
    want("guard 422 a repair regressed after the day's age line is not yet missing", check_ages(reg, {"rows": []}, weekly, ts("2026-12-14T20:47:00Z")) == [])
    want("guard 422 a regressed repair still missing past 50 h is", len(check_ages(reg, {"rows": []}, weekly, ts("2026-12-17T06:30:00Z"))) == 1)
    want("guard 422 the old rule counted from the first failure", ts("2026-12-14T20:47:00Z") - ts(reg["1071"]["repairs"][0]["firstFailureAt"]) > datetime.timedelta(hours=50))
    # Guard 454 (row 220): the add-on's four fixtures first, then the three closes that pass.
    since = ts("2026-12-04T19:00:00Z")

    class Fake:
        judgements = {"249d8303": {"play": "research", "success": True}, "aa11bb22": {"play": "research", "success": False},
                      "sk1": {"play": "pay-outside", "outcome": "SKIPPED_POLICY", "compared": ["x402.opendata.best"]}}
        records = {"https://github.com/HivemindOS-Agents/bee-self-test/actions/runs/1": {"verdict": "passed", "at": "2026-12-04T20:00:00Z", "verified_by": {"check_from": "head"}},
                   "https://github.com/HivemindOS-Agents/bee-self-test/actions/runs/2": {"verdict": "passed", "at": "2026-12-04T20:00:00Z", "verified_by": {"check_from": "base"}}}

        def judgement(self, repo, ref):
            return 85 if ref == "many" else self.judgements.get(ref)

        def record(self, repo, tool, ref):
            return self.records.get(ref)

    run1 = "https://github.com/HivemindOS-Agents/bee-self-test/actions/runs/1"
    tool_row = {"id": "rp-1-t-gfx", "kind": "selfTest", "artifact": "gfx", "state": "RELEASED", "firstFailureAt": "2026-12-04T10:00:00Z",
                "closedAt": "2026-12-04T20:05:00Z", "closedBy": "code: self-test runner passed (" + run1 + ")", "closedRecord": {"kind": "runner", "ref": run1, "ranAt": "2026-12-04T20:00:00Z"}, "cause_code": "selftest-assert-failed"}
    te = {**tool_row, "cause_code": "test-edit-green"}
    got = check_closes({"repairs": [{**te, "originalAssertion": {"sha256": "0" * 64, "ranAt": "2026-12-04T20:00:00Z", "passed": False}}]}, since, Fake(), "hivepunk-1")
    want("guard 454: test edited with passed false stays open", len(got) == 1 and "stays open" in got[0], got)
    got = check_closes({"repairs": [{**te, "originalAssertion": {"sha256": "0" * 64, "ranAt": "2026-12-04T20:00:00Z"}}]}, since, Fake(), "hivepunk-1")
    want("guard 454: test edited with passed missing stays open", len(got) == 1 and "passed is missing" in got[0], got)
    got = check_closes({"repairs": [{**tool_row, "closedRecord": {"kind": "other", "ref": "f971ab9"}}]}, since, Fake(), "hivepunk-1")
    want("guard 454: an unknown closedBy.kind is refused", len(got) == 1 and "refused" in got[0], got)
    skip = {"id": "rp-1-s-pay-outside", "kind": "step:pay-outside", "state": "RELEASED", "closedAt": "2026-12-04T20:05:00Z", "closedBy": {"kind": "skip", "ref": "sk1", "compared": [], "ranAt": "2026-12-04T20:00:00Z"}}
    got = check_closes({"repairs": [skip]}, since, Fake(), "hivepunk-1")
    want("guard 454: an empty-list skip is not a close", len(got) == 1 and "empty-list skip" in got[0], got)
    want("guard 454: publication is refused", len(check_closes({"repairs": [{**tool_row, "closedRecord": {"kind": "publication", "ref": None}}]}, since, Fake(), "hivepunk-1")) == 1)
    want("guard 454: a ref that names no runner record fails", len(check_closes({"repairs": [{**tool_row, "closedRecord": {"kind": "runner", "ref": run1 + "9"}}]}, since, Fake(), "hivepunk-1")) == 1)
    want("guard 454: a base-check close on a head-check record fails", len(check_closes({"repairs": [{**tool_row, "closedRecord": {"kind": "base-check", "ref": run1}}]}, since, Fake(), "hivepunk-1")) == 1)
    step = {"id": "rp-1-s-research", "kind": "step:research", "state": "RELEASED", "closedAt": "2026-12-04T20:05:00Z", "closedRecord": {"kind": "judge", "ref": "aa11bb22"}}
    want("guard 454: a judge that did not pass fails", len(check_closes({"repairs": [step]}, since, Fake(), "hivepunk-1")) == 1)
    got = check_closes({"repairs": [{**step, "closedRecord": {"kind": "judge", "ref": "many"}}]}, since, Fake(), "hivepunk-1")
    want("guard 454: a judge id that names 85 files does not resolve (1071's 249d8303 on 1 Dec)", len(got) == 1 and "85 judgement files" in got[0], got)
    good = [tool_row, {**te, "originalAssertion": {"sha256": "0" * 64, "ranAt": "2026-12-04T20:00:00Z", "passed": True}},
            {**tool_row, "id": "rp-1-t-base", "closedRecord": {"kind": "base-check", "ref": run1[:-1] + "2"}},
            {**step, "closedRecord": {"kind": "judge", "ref": "249d8303"}},
            {**step, "id": "rp-1-s-build-tool", "kind": "step:build-tool", "artifact": "build-tool", "closedRecord": {"kind": "judge", "ref": run1}},
            {**skip, "closedBy": {**skip["closedBy"], "compared": ["x402.opendata.best", "tanod.dev"]}},
            {**tool_row, "closedRecord": {"kind": "other"}, "closedAt": "2026-12-01T06:59:03Z"}]  # before the ship time: history
    got = check_closes({"repairs": good}, since, Fake(), "hivepunk-1")
    want("guard 454: a later passing runner record, an unedited assertion, a base check, a passing judge and a compared skip close", got == [], got)
    print(f"self-test: {passed}/{passed} PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
