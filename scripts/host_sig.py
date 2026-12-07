#!/usr/bin/env python3
"""Host-written proof, checked by anyone (3 Dec 2026 add-on: Part 4 ID 14, Q199 and row 215, guard 449).

Agent and host commits share one bot identity, so a file in an agent's repository or in bee-scouts is the host's only
when a key no agent holds signed it: the HiveOS Evidence Lab's Ed25519 key. Its key id and public key are in this
repository's README ("Evidence Lab signing key"), on the Lab's methodology page and in HivemindOS core
evidence-lab-l2.ts (EVIDENCE_LAB_L2_KEY). The signed texts are HivemindOS core agent-host-sig.ts's; this is their
second copy, and fixtures/host-sig/records.json (made with core's own code) fails here when the two differ.

    python3 scripts/host_sig.py --self-test           # the fixtures only, no network
    python3 scripts/host_sig.py lab [--days N]        # ID 14: the newest N days of L2 audit files (default 2) verify
                                                      # against the README's key, and each matches its manifest
    python3 scripts/host_sig.py judgements DIR...     # Q199: each SKIPPED_POLICY judgement written after the ship
                                                      # time carries a host comparison record that verifies (clones of
                                                      # hivepunk-<n>; the agent and step come from where the file is)
    python3 scripts/host_sig.py checked               # row 215: services/checked.json in bee-scouts, written after the
                                                      # ship time, is host-written entry by entry
    python3 scripts/host_sig.py money DIR...          # row 215: the payment fields; `not_evaluable` until they ship

Q199: a policy skip that says it compared services (a `compared` list, or a no-fit sentence naming them) is a
comparison record. An empty compared list (even signed), a missing field, a run that is not the host judge's for this agent and
step, or a signature that does not verify reads "agent-written", and is no close.
Row 215: an entry is refused unless its writer is the host list job, the commit that wrote the list is on main and
falls between its run's start (less a minute) and 15 minutes after, its signature verifies, its capability's source
is host, its transfer is an exact push, and its quote is at most $0.99 (1.3: with the $0.01 seller check, $1).

Exit 0 when nothing is wrong, 1 when something is, 2 when something could not be read.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import guard_ship  # noqa: E402
from twigpine_mirror import ed25519_verify  # noqa: E402

README = os.path.join(ROOT, "README.md")
FIXTURES = os.path.join(ROOT, "fixtures", "host-sig", "records.json")
SCOUTS = "HivemindOS-Agents/bee-scouts"
RAW = "https://raw.githubusercontent.com/" + SCOUTS + "/main/{path}"
API = "https://api.github.com/repos/" + SCOUTS + "/{path}"
L2_DIR = "evidence-lab/l2"
CHECKED_PATH = "services/checked.json"
HEAD = "hiveos-host-sig-v1"
LIST_WRITER = "hivepunkz-agents/checked-services"
LIST_RUN_MOST = datetime.timedelta(minutes=15)
LISTED_MOST_MICROS = 990_000
# Row 215's money fields: the ship time of the `payment` fields on judgements, None until they exist. Until then every
# judgement read prints not_evaluable and the check exits 0; from it, a funded agent's judgement without them fails.
PAYMENT_FIELDS_SHIP = None
FUNDED = ("547", "632", "1071")
KEY_LINE = re.compile(r"Evidence Lab signing key.*?key id `([0-9a-f]{16})`.*?public key `([A-Za-z0-9+/]{43}=)`", re.S)


class Unread(Exception):
    pass


def readme_key(path=README):
    """(keyid, public key base64) from the README; the key id must be the first 16 hex of the sha256 of the key text."""
    m = KEY_LINE.search(open(path, encoding="utf-8").read())
    if not m:
        raise Unread("the README names no Evidence Lab signing key")
    keyid, public = m.group(1), m.group(2)
    if hashlib.sha256(public.encode()).hexdigest()[:16] != keyid:
        raise Unread("the README's key id is not the sha256 of its public key")
    return keyid, public


def verify(public_b64, text, sig_b64):
    try:
        return ed25519_verify(base64.b64decode(public_b64), text if isinstance(text, bytes) else text.encode(), base64.b64decode(sig_b64))
    except (ValueError, TypeError):
        return False


def sig_text(kind, fields):
    if any(not isinstance(f, str) or "\n" in f or "\r" in f for f in fields):
        return None
    return "\n".join([HEAD, kind] + list(fields))


def canon(compared):
    return json.dumps(sorted({str(x).strip().lower() for x in compared} - {""}), separators=(",", ":"), ensure_ascii=False)


def js_number(x):
    """A number as JavaScript's String() writes it, for the quotes in the signed text."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return str(x)
    if float(x).is_integer():
        return str(int(x))
    return repr(float(x))


def compared_of(skip_reason):
    """The services a no-fit sentence compared ("... (capability: X; compared: a, b)."), as core agentHostComparedOf."""
    m = re.search(r"\bcompared: ([^)]*)\)", str(skip_reason or ""))
    if not m:
        return []
    names = [x.strip() for x in m.group(1).split(",") if x.strip()]
    return [] if len(names) == 1 and names[0].lower() == "none" else names


def claims_comparison(j):
    """A policy skip that says it compared services: a `compared` list, or a no-fit sentence naming them. Only these
    are comparison records; a skip that compared nothing (a daily limit, "compared: none") is no close and no record."""
    if not isinstance(j, dict) or j.get("outcome") != "SKIPPED_POLICY":
        return False
    return bool(j.get("compared")) or bool(compared_of(j.get("skipReason")))


def judge_problem(j, agent, step, keyid, public):
    """Q199, as core agentHostJudgeProblem: None for a host record or a judgement that is no policy skip."""
    if not isinstance(j, dict):
        return "agent-written: not a judgement"
    if j.get("outcome") != "SKIPPED_POLICY":
        return None
    compared = j.get("compared")
    if not isinstance(compared, list) or not compared or not all(isinstance(x, str) and x.strip() for x in compared):
        return "agent-written: no compared list (an empty list is never a close)"
    run = j.get("judgeRunId") if isinstance(j.get("judgeRunId"), str) else ""
    if not run.startswith(f"run-judge:{agent}:{step}:"):
        return "agent-written: its run is not the host judge's run for this agent and step"
    sig = j.get("hostSig")
    if not isinstance(sig, dict) or not isinstance(sig.get("sig"), str) or not isinstance(sig.get("keyid"), str):
        return "agent-written: unsigned"
    if sig["keyid"] != keyid:
        return "agent-written: signed by another key than the Lab's"
    text = sig_text("judge-skip", [agent, step, canon(compared), run])
    if not text or not verify(public, text, sig["sig"]):
        return "agent-written: its signature does not verify for this agent, step and list"
    return None


def parse_time(text):
    try:
        return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None


def entry_problem(e, commit, keyid, public):
    """Row 215, as core agentHostEntryProblem plus the reader's rules: None for a host-written entry."""
    if not isinstance(e, dict):
        return "not an entry"
    cap = e.get("capability")
    if not isinstance(cap, dict) or cap.get("source") != "host":
        return "its capability's source is not host"
    if e.get("quote_scheme") != "exact" or e.get("transfer_style") != "push":
        return "not an exact push transfer"
    try:
        micros = round(float(e.get("quote_usd")) * 1e6)
    except (TypeError, ValueError):
        return "its quote does not read"
    if micros < 0 or micros > LISTED_MOST_MICROS:
        return "its quote is above $0.99, over the $1 a call limit with its $0.01 seller check"
    w = e.get("writtenBy")
    if not isinstance(w, dict) or w.get("workflow") != LIST_WRITER:
        return "not host-written: its writer is not the host list job"
    if not commit or commit.get("branch") != "main":
        return "not host-written: not committed on main"
    started, committed = parse_time(w.get("startedAt")), parse_time(commit.get("at"))
    if not started or not committed or committed < started - datetime.timedelta(minutes=1) or committed > started + LIST_RUN_MOST:
        return "not host-written: its commit falls outside its run's window"
    sig = e.get("hostSig")
    if not isinstance(sig, dict) or sig.get("keyid") != keyid or not isinstance(sig.get("sig"), str):
        return "not host-written: unsigned, or signed by another key"
    fields = [e.get("host"), e.get("url"), str(e.get("payee", "")).lower(), cap.get("name"), cap.get("source"), js_number(e.get("quote_usd")),
              e.get("quote_scheme"), e.get("transfer_style"), e.get("state"), e.get("since"), e.get("trial_receipt") or "",
              w.get("workflow"), w.get("runId"), w.get("startedAt")]
    text = sig_text("checked-entry", [f if isinstance(f, str) else "" for f in fields])
    if not text or not verify(public, text, sig["sig"]):
        return "not host-written: its signature does not verify"
    return None


def envelope_problem(env, keyid, public):
    """ID 14: a DSSE envelope verifies (PAE over its payload) with the Lab key under the Lab's key id."""
    try:
        payload = base64.b64decode(env["payload"])
        ptype = env["payloadType"].encode()
    except (KeyError, TypeError, ValueError, AttributeError):
        return "not a DSSE envelope"
    pae = b"DSSEv1 %d %s %d %s" % (len(ptype), ptype, len(payload), payload)
    sigs = [s for s in env.get("signatures") or [] if isinstance(s, dict) and s.get("keyid") == keyid]
    if not sigs:
        return "no signature under the Lab's key id"
    if not all(verify(public, pae, s.get("sig", "")) for s in sigs):
        return "its signature does not verify against the published Lab key"
    return None


def fetch(url, binary=False):
    headers = {"user-agent": "bee-self-test-host-sig"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as r:
            body = r.read()
    except OSError as error:
        raise Unread(f"{url}: {error.__class__.__name__}")
    return body if binary else json.loads(body)


# A closed week of the agent record joins the L2 manifest of its last day so that day's Base anchor covers it (agents
# service agent-record-api.ts recordApiWeekDayFiles, evidence-lab-l2.ts): plain JSON, its bytes fixed by the manifest's
# sha256 and the anchored day root, never a DSSE envelope. 2026-W49 joined 6 Dec's manifest and ID 14 failed it as "not
# a DSSE envelope" (P-12, 7 Dec 2026). Only this path and subject are read that way; any other non-L2 file still fails.
ANCHORED_ONLY = re.compile(r"^agent-record/weeks/\d{4}-W\d\d\.json$")


def day_root(manifest):
    """sha256-sorted-hex-lines-v1: the sha256 of the manifest files' sha256s, sorted, one a line, each line ended."""
    lines = sorted(str(f.get("sha256") or "") for f in manifest.get("files") or [])
    return hashlib.sha256("".join(h + "\n" for h in lines).encode()).hexdigest()


def manifest_file_problem(day, entry, body, keyid, public):
    """ID 14, one file a day's manifest lists, with its committed bytes: None when it holds."""
    path = str(entry.get("path") or "")
    if hashlib.sha256(body).hexdigest() != entry.get("sha256"):
        return "its bytes are not the manifest's"
    if path.startswith(f"{L2_DIR}/{day}/"):
        try:
            return envelope_problem(json.loads(body), keyid, public)
        except ValueError:
            return "not a DSSE envelope"
    if ANCHORED_ONLY.match(path) and str(entry.get("subject") or "").startswith("hive-agent-record:"):
        return None
    return "not an L2 audit file of its day, nor a file the Lab anchors by its hash"


def lab(days=2):
    keyid, public = readme_key()
    listing = fetch(API.format(path=f"contents/{L2_DIR}"))
    names = sorted(d["name"] for d in listing if isinstance(d, dict) and d.get("type") == "dir" and re.fullmatch(r"\d{4}-\d\d-\d\d", d.get("name", "")))
    if not names:
        raise Unread("no L2 day folder")
    bad, read = [], 0
    for day in names[-days:]:
        manifest = fetch(RAW.format(path=f"{L2_DIR}/{day}/manifest.json"))
        key = manifest.get("key") or {}
        if key.get("keyid") != keyid or key.get("public_key") != public:
            bad.append(f"{day}: its manifest names another key than the README's")
        if manifest.get("day_root") and manifest.get("root_rule") == "sha256-sorted-hex-lines-v1" and manifest["day_root"] != day_root(manifest):
            bad.append(f"{day}: its day_root is not the root of its files' sha256s")
        for f in manifest.get("files") or []:
            body = fetch(RAW.format(path=f["path"]), binary=True)
            read += 1
            why = manifest_file_problem(day, f, body, keyid, public)
            if why:
                bad.append(f"{f['path']}: {why}")
    for line in bad:
        print("FAIL", line)
    print(f"Evidence Lab signatures: {read} files of {', '.join(names[-days:])} read against key {keyid}; {len(bad)} problem(s)")
    return 1 if bad else 0


def git(repo, *args):
    try:
        return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=120, check=True).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise Unread(f"{repo}: git {args[0]}: {error.__class__.__name__}")


def changed_since(repo, since, pattern):
    """Files under work/ a clone changed after `since` and still at HEAD, as git says (the host's history clones have
    no working tree)."""
    out = git(repo, "log", f"--since={since.isoformat()}", "--name-only", "--format=", "--", "work")
    at_head = set(git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", "work").splitlines())
    return sorted({p for p in out.splitlines() if re.fullmatch(pattern, p) and p in at_head})


def read_json(repo, path):
    try:
        return json.loads(git(repo, "show", f"HEAD:{path}"))
    except (Unread, ValueError):
        return None


def agent_of(repo):
    m = re.search(r"hivepunk-(\d+)$", os.path.basename(os.path.normpath(repo)))
    return m.group(1) if m else None


def judgements(dirs):
    keyid, public = readme_key()
    ship = guard_ship.ship_time("Q199")
    bad, read, records, nothing = [], 0, 0, 0
    for repo in dirs:
        agent = agent_of(repo)
        if not agent:
            continue
        for path in changed_since(repo, ship, r"work/.+\.judgement\.json"):
            j = read_json(repo, path)
            if j is None:
                bad.append(f"hivepunk-{agent}/{path}: does not read")
                continue
            read += 1
            if not claims_comparison(j):
                nothing += 1 if isinstance(j, dict) and j.get("outcome") == "SKIPPED_POLICY" else 0
                continue
            records += 1
            step = re.sub(r"\.judgement\.json$", "", path[len("work/"):])
            why = judge_problem(j, agent, step, keyid, public)
            if why:
                bad.append(f"hivepunk-{agent}/{path}: {why}")
    for line in bad:
        print("FAIL", line)
    print(f"Q199 comparison records: {read} judgement(s) written after {ship:%Y-%m-%dT%H:%MZ} read, {records} claim a comparison, "
          f"{nothing} policy skip(s) compared nothing (no close, no record); {len(bad)} problem(s)")
    return 1 if bad else 0


def checked():
    keyid, public = readme_key()
    ship = guard_ship.ship_time("449")
    commits = fetch(API.format(path=f"commits?path={CHECKED_PATH}&sha=main&per_page=1"))
    if not commits:
        raise Unread(f"{CHECKED_PATH} has no commit")
    at = (((commits[0] or {}).get("commit") or {}).get("committer") or {}).get("date")
    when = parse_time(at)
    if not when:
        raise Unread("its commit time does not read")
    if when < ship:
        print(f"checked list: last written {at}, before guard 449's ship time {ship:%Y-%m-%dT%H:%MZ}: not judged")
        return 0
    doc = fetch(RAW.format(path=CHECKED_PATH))
    commit = {"at": at, "branch": "main"}
    bad = [f"{e.get('host') if isinstance(e, dict) else '?'}: {why}" for e in doc.get("entries") or [] for why in [entry_problem(e, commit, keyid, public)] if why]
    for line in bad:
        print("FAIL", line)
    print(f"checked list: {len(doc.get('entries') or [])} entries written {at}; {len(bad)} not host-written")
    return 1 if bad else 0


def money(dirs, ship=PAYMENT_FIELDS_SHIP):
    """Row 215's money fields. Before their ship time each judgement read prints not_evaluable and this exits 0."""
    found = []
    for repo in dirs:
        agent = agent_of(repo)
        if agent:
            found += [(agent, repo, p) for p in git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", "work").splitlines() if p.endswith(".judgement.json")]
    if ship is None:
        for agent, _, path in found[:40]:
            print(f"not_evaluable hivepunk-{agent}/{path}: its payment fields have not shipped")
        print(f"payment fields: not_evaluable ({len(found)} judgement(s) read; they ship with the judgements' `payment` fields)")
        return 0
    bad = []
    for agent, repo, path in found:
        j = read_json(repo, path) if agent in FUNDED else None
        if isinstance(j, dict) and j.get("play") == "outside" and not isinstance((j.get("payment") or {}).get("usd"), (int, float)):
            bad.append(f"hivepunk-{agent}/{path}: no payment.usd")
    for line in bad:
        print("FAIL", line)
    return 1 if bad else 0


def self_test():
    fx = json.load(open(FIXTURES, encoding="utf-8"))
    keyid, public = fx["key"]["keyid"], fx["key"]["public_key"]
    bad, n = [], 0
    for case in fx["judgements"]:
        n += 1
        got = judge_problem(case["judgement"], case["agent"], case["step"], keyid, public)
        if (got is None) != (case["want"] == "ok") or (got and not got.startswith("agent-written")):
            bad.append(f"Q199 {case['name']}: {got or 'ok'}, wanted {case['want']}")
    for case in fx["entries"]:
        n += 1
        got = entry_problem(case["entry"], case["commit"], keyid, public)
        if (got is None) != (case["want"] == "ok"):
            bad.append(f"row 215 {case['name']}: {got or 'ok'}, wanted {case['want']}")
    for case in fx["l2"]:
        n += 1
        got = envelope_problem(case["envelope"], keyid, public)
        if (got is None) != (case["want"] == "ok"):
            bad.append(f"ID 14 {case['name']}: {got or 'ok'}, wanted {case['want']}")
    # ID 14 (P-12, 7 Dec 2026): a closed week of the agent record in a day's manifest is held to its hash, not a signature;
    # any other file that is not that day's L2 envelope still fails, and the day root is the root of the listed hashes.
    week = json.dumps({"kind": "hive.agent-record.week.v1"}).encode()
    entry = lambda path, subject, body: {"path": path, "subject": subject, "sha256": hashlib.sha256(body).hexdigest()}
    for name, args, want in [
        ("a closed week in the manifest, its hash right", ("2026-12-06", entry("agent-record/weeks/2026-W49.json", "hive-agent-record:2026-W49", week), week), None),
        ("a closed week whose bytes changed", ("2026-12-06", entry("agent-record/weeks/2026-W49.json", "hive-agent-record:2026-W49", week), week + b" "), "its bytes are not the manifest's"),
        ("another plain file in the manifest", ("2026-12-06", entry("agent-record/notes.json", "hive-agent-record:x", week), week), "not an L2 audit file of its day, nor a file the Lab anchors by its hash"),
        ("an L2 file that is not an envelope", ("2026-12-06", entry("evidence-lab/l2/2026-12-06/86.json", "x", week), week), "not a DSSE envelope"),
    ]:
        n += 1
        got = manifest_file_problem(*args, keyid, public)
        if got != want:
            bad.append(f"ID 14 {name}: {got}, wanted {want}")
    n += 1
    m6 = {"files": [{"sha256": "b" * 64}, {"sha256": "a" * 64}]}
    if day_root(m6) != hashlib.sha256(("a" * 64 + "\n" + "b" * 64 + "\n").encode()).hexdigest():
        bad.append("ID 14: day_root is not sha256-sorted-hex-lines-v1")
    # Only a skip that says it compared services is held to a record; one that compared nothing is no close.
    n += 1
    if [claims_comparison(j) for j in ({"outcome": "SKIPPED_POLICY", "skipReason": "Skipped: it already opened its bee-scouts issue today."},
            {"outcome": "SKIPPED_POLICY", "skipReason": "Skipped: ... (capability: search; compared: none). Nothing was paid."},
            {"outcome": "SKIPPED_POLICY", "skipReason": "No vetted outside service under $1 fits this step (capability: search; compared: a.example)."},
            {"outcome": "SKIPPED_POLICY", "compared": ["a.example"]}, {"outcome": "DONE", "compared": ["a.example"]})] != [False, False, True, True, False]:
        bad.append("claims_comparison does not read which skips claim a comparison")
    # The README's key reads, and its key id is its sha256; js_number writes quotes as JavaScript does.
    n += 1
    try:
        readme_key()
    except Unread as error:
        bad.append(str(error))
    n += 1
    if [js_number(x) for x in (0.6, 1, 0.05, 0.99, 1.0)] != ["0.6", "1", "0.05", "0.99", "1"]:
        bad.append("js_number does not write numbers as JavaScript does")
    n += 1
    if canon([" B.example", "a.example", "b.example"]) != '["a.example","b.example"]':
        bad.append("canon is not core's canonical list")
    # Before the payment fields ship, money exits 0 and says not_evaluable.
    n += 1
    if money([], None) != 0:
        bad.append("money did not exit 0 before its ship time")
    for line in bad:
        print("FAIL", line)
    print(f"host_sig self-test: {n - len(bad)} of {n} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    try:
        if argv[:1] == ["lab"]:
            days = int(argv[argv.index("--days") + 1]) if "--days" in argv else 2
            return lab(days)
        if argv[:1] == ["judgements"] and len(argv) > 1:
            return judgements(argv[1:])
        if argv[:1] == ["checked"]:
            return checked()
        if argv[:1] == ["money"]:
            return money(argv[1:])
    except (Unread, guard_ship.NoShipTime) as error:  # could not be read: never a pass
        print(f"STOP {error}", file=sys.stderr)
        return 2
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
