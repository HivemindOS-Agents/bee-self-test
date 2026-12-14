#!/usr/bin/env python3
"""The one record of an outside run, free or paid (dev update 2026-11-27 rows 133 and 134, guards 297, 298 and 310).

outside-seed.yml's record job calls this after a run, with the run job's counts in its environment. The same function
writes the public results file whether the run was the Monday seed rerun or a paid outside check, so a paid check of
the same commit and the same result produces the same public record as a free one, by construction (guard 297).

  - A free run (the seed, or a new entry of the weekly batch): outside/results/<owner>__<repo>.json, as before.
  - A paid check (repository_dispatch outside-check, check_id elc-<24 hex>): outside/checks/<check_id>.json, which the
    agents service reads to settle or release the payment: `completed` is true only when the tests ran to a summary
    (state ran or held). When the repository is a seed entry, its results file is written by the same function and the
    entry's pinned commit in seed.json moves to the checked commit; an unlisted repository gets its checks file only.
  - A non-pass is held on the same commit with no counts (the hold), in both files. The hold's 7 days start on the
    first note to the project about that commit (2 Dec 2026 update, row 207, HB-148, guard 438), never on the run day:
    a listed entry with no note on record stays "Ran; counts held for the project to respond" at every rerun. Notes
    are the invitation ledger the agents service keeps (bee-scouts outside/lab-invites.jsonl, one row per note that
    opened an issue); the record job reads it into NOTES_FILE. An unlisted paid check (checks file only, never a Lab
    card) keeps the old clock, 7 days from the run that first held it.
  - A check of HivemindOS's own work (owner HivemindOS-Agents or LiamVisionary) is refused: Hive work is checked free
    and never reaches the paid path. A withdrawn repository (outside/withdrawn.json) never gets a results file again.

  outside_record.py repro        one leg of an outside candidate's reproduction (repository_dispatch outside-repro, the
                                 agents service's core agent-outside-gate.ts): REPRO (the dispatch's payload) and the
                                 run's counts from the environment; writes outside/repro/<candidate>-<role>-<leg>.json,
                                 counts only, and prints its path. The verdict (fails at A, passes at B) is the agents
                                 service's, from both legs' records, never this file's.
  outside_record.py write        reads WANT, CHECK_ID, COMMIT, STATE, PASSED, FAILED, TOTAL, RUNNER, REASON, LOCK, RUN,
                                 TEST_COMMAND and NOTES_FILE from the environment; writes under the current directory
  outside_record.py --self-test  paid and free give identical results files (but run and ran_at), and the other rules

Runs no outside code."""
import copy, datetime, hashlib, json, os, pathlib, re, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runtime_verdict  # noqa: E402

HIVE_OWNERS = {"hivemindos-agents", "liamvisionary"}
REPO = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
CHECK_ID = re.compile(r"^elc-[0-9a-f]{24}$")
REPRO_ID = re.compile(r"^ocd-[1-9][0-9]{0,5}-[0-9a-z]{6,12}$")
AGENT = re.compile(r"^[1-9][0-9]{0,5}$")
OWNER = re.compile(r"^0x[0-9a-fA-F]{40}$")
HOLD_DAYS = 7
REFUSED_HIVE = "refused: HivemindOS's own work is checked free and never on the paid path"


def stamp_of(now):
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(stamp):
    return datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def is_hive(repo):
    return repo.split("/")[0].lower() in HIVE_OWNERS


def withdrawn_hash(repo):
    """The only thing outside/withdrawn.json says of a withdrawn repository: never its name."""
    return hashlib.sha256(f"hiveos-evidence-lab-withdrawn:{repo.lower()}".encode()).hexdigest()


def claim_nonce(repo):
    """The claim nonce, as core evidence-lab-outside.ts evidenceLabOutsideNonce makes it."""
    return "hiveos-claim-" + hashlib.sha256(f"hiveos-evidence-lab-claim:{repo.lower()}".encode()).hexdigest()[:16]


def load_withdrawn(root):
    """The hashes never run or re-added: outside/withdrawn.json (removed at the operator's request) and
    outside/lab_withdrawn.json (withdrawn by the Lab's own decision, row 208; kept apart so the operator count stays
    true)."""
    out = set()
    for name in ("withdrawn.json", "lab_withdrawn.json"):
        try:
            data = json.loads((pathlib.Path(root) / "outside" / name).read_text())
            out |= {e["repo_sha256"] for e in data.get("entries", []) if isinstance(e, dict) and isinstance(e.get("repo_sha256"), str)}
        except (OSError, ValueError, AttributeError):
            pass
    return out


REFUSED = "ran, refused"  # row 206 (guard 437): the sandbox refused the test step; see scripts/outside_sandbox.py


def first_note_at(notes, repo, commit):
    """The first note to `repo` about `commit` that opened an issue (the invitation ledger's rows), or None. A row with no
    commit (written before notes carried one) counts for any commit. Never a note that did not reach the project."""
    at = [r["at"] for r in notes if isinstance(r, dict) and str(r.get("repo") or "").lower() == repo.lower() and r.get("issue")
          and isinstance(r.get("at"), str) and (not r.get("commit") or r.get("commit") == commit)]
    good = []
    for a in at:
        try:
            good.append(stamp_of(parse(a)))
        except ValueError:
            continue
    return min(good) if good else None


def load_notes(path):
    """The invitation ledger as rows (JSON lines). Unreadable or absent: no notes, so every hold stays held."""
    rows = []
    try:
        text = pathlib.Path(path).read_text() if path else ""
    except OSError:
        return rows
    for line in text.splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def results_record(entry, outcome, before, now, run, notes=None, clock="note"):
    """The public record of one run of `entry` (repo, name, commit, dir, test, added). `outcome`: state ("ran" or
    "couldn't run"), passed, failed, total, runner, reason, lock. `before`: the previous record for the same file.
    `notes`: the invitation ledger's rows; `clock` "note" (a listed entry: the hold's days start on the first note) or
    "run" (an unlisted paid check: from the run that first held it)."""
    stamp = stamp_of(now)
    rec = {"v": 1, "kind": "outside-seed", "repo": entry["repo"], "name": entry.get("name") or entry["repo"], "commit": entry["commit"],
           "dir": entry.get("dir") or ".", "command": entry.get("test") or "", "lockfile_sha256": outcome.get("lock") or None,
           "ran_at": stamp, "run": run, "listing_source": "listed_by_hiveos", "network": "off while the tests ran", "keys": "none"}
    if entry.get("added"):
        rec["listed_at"] = entry["added"]
    # Row 206 (guard 437, rule 5): the exact runner image and the counts parser the run was read with.
    for key in ("runner_image", "parser"):
        if outcome.get(key):
            rec[key] = re.sub(r"[^A-Za-z0-9 ._:-]", "", str(outcome[key]))[:80]
    state = outcome.get("state") if outcome.get("state") in ("ran", "couldn't run", REFUSED) else "couldn't run"
    if state == REFUSED:
        # Rule 6: the sandbox refused its test step. Never counted, never passed, whatever its tests printed.
        rec.update(state=REFUSED, reason=outcome.get("reason") or "ran, refused")
    elif state == "ran":
        p, f, t = int(outcome.get("passed") or 0), int(outcome.get("failed") or 0), int(outcome.get("total") or 0)
        counts = {"passed": p, "failed": f, "total": t, "runner": re.sub(r"[^A-Za-z -]", "", str(outcome.get("runner") or ""))[:24]}
        if f == 0:
            rec.update(state="ran", **counts)
        else:
            held_at = before.get("held_at") if before.get("state") == "held" and before.get("commit") == entry["commit"] and before.get("held_at") else stamp
            start = held_at if clock == "run" else first_note_at(notes or [], entry["repo"], entry["commit"])
            if start and (now - parse(start)).days >= HOLD_DAYS:
                rec.update(state="ran", held_from=held_at, **counts)
                if clock != "run":
                    rec["first_note_at"] = start
            elif start:
                rec.update(state="held", held_at=held_at, held_until=stamp_of(parse(start) + datetime.timedelta(days=HOLD_DAYS)))
                if clock != "run":
                    rec["first_note_at"] = start
            else:
                # No note yet: held with no end date. The card reads "Ran; counts held for the project to respond".
                rec.update(state="held", held_at=held_at, first_note_at=None)
    else:
        rec.update(state="couldn't run", reason=outcome.get("reason") or "couldn't run here")
    # Row 179 (guard 396): what the tests need (the seed entry's own runtime_required, with the checker's floor from
    # the run added) and what they ran on. The sandbox has the network off, so never a chain or a facilitator.
    required = runtime_verdict.union(entry.get("runtime_required"), outcome.get("runtime_floor"))
    return runtime_verdict.stamp(rec, required, outcome.get("runtime_ran") or "")


def check_record(check_id, rec):
    """The paid check's own file, from the same public record: settle only when `completed`."""
    out = {"v": 1, "kind": "outside-check", "check_id": check_id, "repo": rec["repo"], "commit": rec["commit"], "ran_at": rec["ran_at"],
           "run": rec["run"], "completed": rec["state"] in ("ran", "held"), "state": rec["state"]}
    out.update({k: rec[k] for k in ("runtime_required", "runtime_ran", "runtime_verdict") if k in rec})
    if rec["state"] == "ran":
        out.update({k: rec[k] for k in ("passed", "failed", "total", "runner")})
    elif rec["state"] == "held":
        out["held_at"] = rec.get("held_at")
        out["held_until"] = rec.get("held_until")
    else:
        out["reason"] = rec.get("reason") or "couldn't run here"
    return out


def _dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def _read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def write(env, root=".", now=None):
    """The record job's step. Returns the list of files written (relative paths)."""
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    seed_path = root / "outside" / "seed.json"
    seed = json.loads(seed_path.read_text())
    want = env.get("WANT", "")
    check_id = env.get("CHECK_ID", "")
    outcome = {k.lower(): env.get(k, "") for k in ("STATE", "PASSED", "FAILED", "TOTAL", "RUNNER", "REASON", "LOCK", "RUNTIME_FLOOR", "RUNTIME_RAN", "RUNNER_IMAGE", "PARSER")}
    run = env.get("RUN", "")
    notes = load_notes(env.get("NOTES_FILE", ""))
    entry = next((e for e in seed["entries"] if e["repo"] == want), None)
    written = []
    if not check_id:
        if not entry or withdrawn_hash(entry["repo"]) in load_withdrawn(root):
            return written
        path = root / "outside" / "results" / f"{entry['repo'].replace('/', '__')}.json"
        _dump(path, results_record(entry, outcome, _read(path), now, run, notes))
        return [str(path.relative_to(root))]
    commit = env.get("COMMIT", "")
    if not CHECK_ID.match(check_id) or not REPO.match(want) or not SHA.match(commit):
        return written
    check_path = root / "outside" / "checks" / f"{check_id}.json"
    if is_hive(want):
        rec = results_record({"repo": want, "commit": commit, "test": ""}, {"state": "couldn't run", "reason": REFUSED_HIVE}, {}, now, run)
        _dump(check_path, check_record(check_id, rec))
        return [str(check_path.relative_to(root))]
    # A listed entry's public record moves only to its pinned commit again or to the repository's current head
    # (HEAD_COMMIT, read by the record job): a buyer can never pin someone's card to an older commit of their choosing.
    moves = entry is not None and commit in (entry["commit"], env.get("HEAD_COMMIT", ""))
    if entry and moves and withdrawn_hash(want) not in load_withdrawn(root):
        listed = dict(entry, commit=commit)
        path = root / "outside" / "results" / f"{want.replace('/', '__')}.json"
        rec = results_record(listed, outcome, _read(path), now, run, notes)
        _dump(path, rec)
        entry["commit"] = commit
        seed_path.write_text(json.dumps(seed, indent=2) + "\n")
        written += [str(path.relative_to(root)), str(seed_path.relative_to(root))]
    else:
        # Unlisted: the hold reads the newest earlier check of the same repository at the same commit.
        before = {}
        for p in sorted((root / "outside" / "checks").glob("elc-*.json")):
            prior = _read(p)
            if prior.get("repo") == want and prior.get("commit") == commit and prior.get("state") == "held":
                if isinstance(prior.get("held_at"), str):
                    before = {"state": "held", "commit": commit, "held_at": prior["held_at"]}
                elif isinstance(prior.get("held_until"), str):
                    before = {"state": "held", "commit": commit, "held_at": stamp_of(parse(prior["held_until"]) - datetime.timedelta(days=HOLD_DAYS))}
        rec = results_record({"repo": want, "commit": commit, "test": env.get("TEST_COMMAND", "")}, outcome, before, now, run, clock="run")
    _dump(check_path, check_record(check_id, rec))
    return written + [str(check_path.relative_to(root))]


def repro_payload(text):
    """An outside-repro dispatch's payload, checked: the candidate, its role and leg, the target, the fork it runs and
    the commit; a peer's agent and owner for the peer role. None when it is not one."""
    try:
        p = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        return None
    if not isinstance(p, dict):
        return None
    out = {k: str(p.get(k) or "") for k in ("candidate", "role", "leg", "target", "repo", "commit", "agent", "peer", "peer_owner")}
    if not REPRO_ID.match(out["candidate"]) or out["role"] not in ("builder", "peer") or out["leg"] not in ("test", "fix"):
        return None
    if not REPO.match(out["target"]) or not REPO.match(out["repo"]) or not SHA.match(out["commit"]) or not AGENT.match(out["agent"]):
        return None
    if out["repo"].split("/")[0].lower() == out["target"].split("/")[0].lower():
        return None  # A fork runs, never the project's own repository.
    if out["role"] == "peer" and (not AGENT.match(out["peer"]) or not OWNER.match(out["peer_owner"]) or out["peer"] == out["agent"]):
        return None
    if out["role"] == "builder":
        out["peer"] = out["peer_owner"] = ""
    return out


def repro(env, root=".", now=None):
    """The record of one reproduction leg: what ran, where, and its counts. Returns its path, or None."""
    p = repro_payload(env.get("REPRO", ""))
    if not p:
        return None
    now = now or datetime.datetime.now(datetime.timezone.utc)
    state = env.get("STATE", "")
    reason = env.get("REASON", "") or None
    if is_hive(p["target"]):
        state, reason = "couldn't run", REFUSED_HIVE
    if state not in ("ran", "couldn't run", "ran, refused"):
        state, reason = "couldn't run", reason or "couldn't run here: the run did not finish"
    count = lambda k: int(env[k]) if state == "ran" and re.fullmatch(r"[0-9]{1,7}", env.get(k, "")) else None
    rec = {"v": 1, "kind": "outside-repro", "candidate": p["candidate"], "role": p["role"], "leg": p["leg"], "target": p["target"],
           "repo": p["repo"], "commit": p["commit"], "command": env.get("TEST_COMMAND", ""), "state": state,
           "passed": count("PASSED"), "failed": count("FAILED"), "total": count("TOTAL"), "reason": None if state == "ran" else reason,
           "run": env.get("RUN", ""), "ran_at": stamp_of(now), "agent": p["agent"], "peer": p["peer"] or None, "peer_owner": p["peer_owner"] or None,
           "runner_image": env.get("RUNNER_IMAGE", ""), "parser": env.get("PARSER", "")}
    if state == "ran" and rec["total"] is None:
        rec.update(state="couldn't run", reason="couldn't run here: no test summary was found", passed=None, failed=None)
    path = pathlib.Path(root) / "outside" / "repro" / f"{p['candidate']}-{p['role']}-{p['leg']}.json"
    _dump(path, rec)
    return str(path.relative_to(pathlib.Path(root)))


def self_test():
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    seed = {"v": 1, "entries": [{"repo": "acme/tool", "name": "Acme tool", "commit": "a" * 40, "dir": ".", "install": "npm ci", "test": "npm test", "added": "2026-11-27", "batch": 0}]}
    t0 = datetime.datetime(2026, 12, 1, 9, 0, tzinfo=datetime.timezone.utc)
    passed = {"STATE": "ran", "PASSED": "12", "FAILED": "0", "TOTAL": "12", "RUNNER": "jest", "LOCK": "b" * 64}
    failing = {"STATE": "ran", "PASSED": "10", "FAILED": "2", "TOTAL": "12", "RUNNER": "jest", "LOCK": "b" * 64}
    # Two runs at the same moment: a first hold is dated from the run itself, so only the run link may differ.
    strip = lambda d: {k: v for k, v in d.items() if k not in ("run", "ran_at")}

    def fresh(extra_files=None):
        d = pathlib.Path(tempfile.mkdtemp(prefix="outside-record-"))
        _dump(d / "outside" / "seed.json", copy.deepcopy(seed))
        for rel, data in (extra_files or {}).items():
            _dump(d / rel, data)
        return d
    res = "outside/results/acme__tool.json"
    for name, outcome in (("a pass", passed), ("a non-pass", failing)):
        free, paid = fresh(), fresh()
        write(dict(outcome, WANT="acme/tool", RUN="https://x/free"), free, t0)
        write(dict(outcome, WANT="acme/tool", RUN="https://x/paid", CHECK_ID="elc-" + "1" * 24, COMMIT="a" * 40), paid, t0)
        a, b = _read(free / res), _read(paid / res)
        ok(a and strip(a) == strip(b), f"{name}: paid and free results differ: {a} {b}")
        ok(a.get("listed_at") == "2026-11-27", f"{name}: listed_at not copied")
        chk = _read(paid / "outside" / "checks" / ("elc-" + "1" * 24 + ".json"))
        ok(chk.get("completed") is True, f"{name}: a run to a summary is completed")
        if outcome is failing:
            ok(a["state"] == "held" and "passed" not in chk and chk["state"] == "held", f"{name}: a non-pass is held with no counts")
        else:
            ok(chk.get("passed") == 12 and chk.get("total") == 12, f"{name}: counts on a pass")
    # Row 207 (guard 438): the hold's 7 days start on the first note, never on the run day. A 4 Dec hold rerun on Mon 7
    # Dec with no note on record stays held, with no counts and no end date, paid or free alike.
    held = {"v": 1, "kind": "outside-seed", "repo": "acme/tool", "commit": "a" * 40, "state": "held", "held_at": stamp_of(t0), "first_note_at": None}
    later = t0 + datetime.timedelta(days=7, hours=1)
    free, paid = fresh({res: held}), fresh({res: held})
    write(dict(failing, WANT="acme/tool", RUN="r1"), free, later)
    write(dict(failing, WANT="acme/tool", RUN="r2", CHECK_ID="elc-" + "2" * 24, COMMIT="a" * 40), paid, later)
    a = _read(free / res)
    ok(a["state"] == "held" and "passed" not in a and a.get("first_note_at") is None and "held_until" not in a and a["held_at"] == stamp_of(t0),
       f"no note: a week later the hold stays held, no counts, no end date: {a}")
    ok(strip(a) == strip(_read(paid / res)), "no note: paid and free the same")
    # Row 207: no flip on Monday 7 Dec, at either Monday run (outside-seed 09:00 UTC, outside-batch 12:00 UTC, which
    # writes no results file at all): a 30 Nov hold with no note, or with a note sent on 3 Dec, stays held at both.
    hold30 = dict(held, held_at="2026-11-30T21:44:19Z")
    for at in ("2026-12-07T09:00:00Z", "2026-12-07T12:00:00Z"):
        for note in (None, "2026-12-03T08:20:00Z"):
            dd = fresh({res: hold30})
            nf7 = pathlib.Path(tempfile.mkdtemp(prefix="outside-notes7-")) / "n.jsonl"
            nf7.write_text(json.dumps({"repo": "acme/tool", "at": note, "issue": "https://x/1", "commit": "a" * 40}) + "\n" if note else "")
            write(dict(failing, WANT="acme/tool", RUN="r", NOTES_FILE=str(nf7)), dd, parse(at))
            got7 = _read(dd / res)
            ok(got7["state"] == "held" and "passed" not in got7, f"Mon 7 Dec {at[11:16]} UTC, note {note}: still held: {got7.get('state')}")
    # An old record still carrying held_until from the run-day clock (the 27 Nov holds) does not flip on its date.
    old = dict(held, held_until=stamp_of(t0 + datetime.timedelta(days=7)))
    old.pop("first_note_at")
    d = fresh({res: old})
    write(dict(failing, WANT="acme/tool", RUN="r1"), d, t0 + datetime.timedelta(days=10))
    ok(_read(d / res)["state"] == "held", "an old held_until is not a note: still held")
    # A note that opened an issue: held until 7 days after it, then counts, paid or free alike.
    notes_dir = pathlib.Path(tempfile.mkdtemp(prefix="outside-notes-"))
    note_at = t0 + datetime.timedelta(days=2)
    (notes_dir / "n.jsonl").write_text(json.dumps({"repo": "Acme/Tool", "at": stamp_of(note_at), "issue": "https://github.com/acme/tool/issues/9", "commit": "a" * 40}) + "\n"
                                       + json.dumps({"repo": "acme/tool", "at": stamp_of(t0), "issue": None}) + "\nnot json\n")
    nf = str(notes_dir / "n.jsonl")
    d = fresh({res: held})
    write(dict(failing, WANT="acme/tool", RUN="r1", NOTES_FILE=nf), d, note_at + datetime.timedelta(days=3))
    a = _read(d / res)
    ok(a["state"] == "held" and a.get("first_note_at") == stamp_of(note_at) and a.get("held_until") == stamp_of(note_at + datetime.timedelta(days=7)),
       f"a note three days ago: held until 7 days after it: {a}")
    later = note_at + datetime.timedelta(days=7, hours=1)
    free, paid = fresh({res: held}), fresh({res: held})
    write(dict(failing, WANT="acme/tool", RUN="r1", NOTES_FILE=nf), free, later)
    write(dict(failing, WANT="acme/tool", RUN="r2", NOTES_FILE=nf, CHECK_ID="elc-" + "2" * 24, COMMIT="a" * 40), paid, later)
    a = _read(free / res)
    ok(a["state"] == "ran" and a.get("passed") == 10 and a.get("first_note_at") == stamp_of(note_at) and a.get("held_from") == stamp_of(t0),
       f"7 days after the note: counts, with the note on record: {a}")
    ok(strip(a) == strip(_read(paid / res)), "after the note's 7 days: same counts paid or free")
    # A note about another commit, or one whose issue never opened, is not a note about this commit.
    (notes_dir / "o.jsonl").write_text(json.dumps({"repo": "acme/tool", "at": stamp_of(t0), "issue": "https://x/1", "commit": "e" * 40}) + "\n")
    d = fresh({res: held})
    write(dict(failing, WANT="acme/tool", RUN="r1", NOTES_FILE=str(notes_dir / "o.jsonl")), d, t0 + datetime.timedelta(days=30))
    ok(_read(d / res)["state"] == "held", "a note about another commit does not start this commit's clock")
    d = fresh({res: held})
    write(dict(failing, WANT="acme/tool", RUN="r1", NOTES_FILE=str(notes_dir / "missing.jsonl")), d, t0 + datetime.timedelta(days=30))
    ok(_read(d / res)["state"] == "held", "an unreadable ledger: no note, still held")
    # A paid check of the repository's current head moves the seed's pin.
    d = fresh()
    write(dict(passed, WANT="acme/tool", RUN="r", CHECK_ID="elc-" + "3" * 24, COMMIT="c" * 40, HEAD_COMMIT="c" * 40), d, t0)
    ok(_read(d / "outside" / "seed.json")["entries"][0]["commit"] == "c" * 40 and _read(d / res)["commit"] == "c" * 40, "the pin moves to the checked head")
    # Any other commit (an older one a buyer picked): its checks file only; the card and the pin stay.
    d = fresh()
    files = write(dict(passed, WANT="acme/tool", RUN="r", CHECK_ID="elc-" + "6" * 24, COMMIT="d" * 40, HEAD_COMMIT="c" * 40), d, t0)
    ok(files == ["outside/checks/elc-" + "6" * 24 + ".json"] and _read(d / "outside" / "seed.json")["entries"][0]["commit"] == "a" * 40, f"a commit that is neither the pin nor the head moves nothing: {files}")
    # Incomplete: not completed, never settled.
    d = fresh()
    write({"STATE": "couldn't run", "REASON": "couldn't run here: the install did not complete (exit 1)", "WANT": "acme/tool", "RUN": "r", "CHECK_ID": "elc-" + "4" * 24, "COMMIT": "a" * 40}, d, t0)
    chk = _read(d / "outside" / "checks" / ("elc-" + "4" * 24 + ".json"))
    ok(chk.get("completed") is False and chk.get("reason", "").startswith("couldn't run here"), "an incomplete check is not completed")
    # Unlisted: the checks file only.
    d = fresh()
    files = write(dict(passed, WANT="other/thing", RUN="r", CHECK_ID="elc-" + "5" * 24, COMMIT="d" * 40, TEST_COMMAND="npm test"), d, t0)
    ok(files == ["outside/checks/elc-" + "5" * 24 + ".json"] and not (d / "outside" / "results").exists(), f"an unlisted check writes its checks file only: {files}")
    # Hive work: refused, not completed, no results.
    d = fresh()
    write(dict(passed, WANT="HivemindOS-Agents/hivepunk-547", RUN="r", CHECK_ID="elc-" + "6" * 24, COMMIT="d" * 40), d, t0)
    chk = _read(d / "outside" / "checks" / ("elc-" + "6" * 24 + ".json"))
    ok(chk.get("completed") is False and chk.get("reason") == REFUSED_HIVE, "a Hive repository is refused on the paid path")
    # Withdrawn: no results file again from the seed run.
    d = fresh({"outside/withdrawn.json": {"v": 1, "entries": [{"repo_sha256": withdrawn_hash("acme/tool"), "withdrawn_at": stamp_of(t0), "issue": "https://github.com/x/y/issues/1"}]}})
    ok(write(dict(passed, WANT="acme/tool", RUN="r"), d, t0) == [], "a withdrawn repository is not recorded")
    d = fresh({"outside/lab_withdrawn.json": {"v": 1, "entries": [{"repo_sha256": withdrawn_hash("acme/tool"), "withdrawn_at": stamp_of(t0), "by": "the Lab", "reason": "x"}]}})
    ok(write(dict(passed, WANT="acme/tool", RUN="r"), d, t0) == [], "a repository the Lab withdrew (row 208) is not recorded")
    # Row 179: the runtime fields, the author's requirement kept and the checker's floor added.
    d = fresh()
    write(dict(passed, WANT="acme/tool", RUN="r", RUNTIME_FLOOR="node-22", RUNTIME_RAN="node-22"), d, t0)
    rec = _read(d / res)
    ok(rec.get("runtime_required") == "node-22" and rec.get("runtime_ran") == "node-22" and rec.get("runtime_verdict") == "matches", f"runtime fields on a run: {rec}")
    d = fresh()
    seed_rt = copy.deepcopy(seed); seed_rt["entries"][0]["runtime_required"] = "base-mainnet,facilitator-real"
    _dump(d / "outside" / "seed.json", seed_rt)
    write(dict(passed, WANT="acme/tool", RUN="r", RUNTIME_FLOOR="node-22", RUNTIME_RAN="node-22"), d, t0)
    rec = _read(d / res)
    ok(rec.get("runtime_required") == "base-mainnet,facilitator-real,node-22" and rec.get("runtime_verdict") == "inconclusive",
       f"an author's settlement requirement on a network-off run reads inconclusive: {rec}")
    ok(claim_nonce("Acme/Tool") == claim_nonce("acme/tool") and len(claim_nonce("a/b")) == len("hiveos-claim-") + 16, "the claim nonce")
    for b in bad:
        print("FAIL", b)
    # Row 206 (guard 437): a refused test step is "ran, refused" with its reason and no counts, even when its tests
    # printed a pass; every record carries the runner image and the parser; a refused paid check is not completed.
    d = fresh()
    write({**passed, "STATE": REFUSED, "REASON": "ran, refused: its test step reached for the network (1.1.1.1:443)", "WANT": "acme/tool", "RUN": "r",
           "RUNNER_IMAGE": "ubuntu26 20261122.9.1", "PARSER": "aaaaaaaaaaaa outside_counts.py sha256:0123456789abcdef"}, d, t0)
    rec = _read(d / res)
    ok(rec.get("state") == REFUSED and "passed" not in rec and "reached for the network" in rec.get("reason", ""), "a refused test step is never counted as passed")
    ok(rec.get("runner_image") == "ubuntu26 20261122.9.1" and rec.get("parser", "").endswith("sha256:0123456789abcdef"), "the runner image and the parser are in the record")
    ok(check_record("elc-" + "5" * 24, rec)["completed"] is False, "a refused paid check is not completed")
    # An outside candidate's reproduction leg: counts only, its own file, the peer named on a peer's leg.
    payload = {"candidate": "ocd-547-mj0abc12", "role": "peer", "leg": "test", "target": "someone/project", "repo": "hivemindos-bot/project",
               "commit": "a" * 40, "agent": "547", "peer": "667", "peer_owner": "0x" + "2" * 40}
    with tempfile.TemporaryDirectory() as tmpd:
        got = repro({"REPRO": json.dumps(payload), "STATE": "ran", "PASSED": "41", "FAILED": "1", "TOTAL": "42", "TEST_COMMAND": "python -m pytest", "RUN": "r"}, tmpd)
        rec = _read(pathlib.Path(tmpd) / (got or "x"))
        ok(got == "outside/repro/ocd-547-mj0abc12-peer-test.json" and rec.get("failed") == 1 and rec.get("total") == 42 and rec.get("peer") == "667", "a reproduction leg is recorded with its counts")
        ok("output" not in rec and rec.get("reason") is None, "a reproduction leg carries no output")
        held = _read(pathlib.Path(tmpd) / repro({"REPRO": json.dumps(dict(payload, leg="fix")), "STATE": "couldn't run", "REASON": "couldn't run here: the install did not complete (exit 1)", "PASSED": "9"}, tmpd))
        ok(held.get("state") == "couldn't run" and held.get("passed") is None and "install" in held.get("reason", ""), "a leg that could not run has no counts")
        ok(repro({"REPRO": json.dumps(dict(payload, target="HivemindOS-Agents/bee-scouts", repo="hivemindos-bot/bee-scouts"))}, tmpd) and _read(pathlib.Path(tmpd) / "outside/repro/ocd-547-mj0abc12-peer-test.json").get("reason") == REFUSED_HIVE, "a Hive repository is refused as a target")
    ok(repro_payload(json.dumps(dict(payload, repo="someone/project"))) is None, "the project's own repository never runs as the fork")
    ok(repro_payload(json.dumps(dict(payload, peer="547"))) is None, "a peer is never the builder")
    ok(repro_payload(json.dumps(dict(payload, candidate="ocd-0-x"))) is None, "a candidate id is checked")
    ok(repro_payload(json.dumps(dict(payload, role="builder")))["peer"] == "", "a builder's leg names no peer")
    print(f"outside_record self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:2] == ["repro"]:
        f = repro(dict(os.environ))
        if f:
            print(f)
        sys.exit(0)
    if sys.argv[1:2] == ["write"]:
        for f in write(dict(os.environ)):
            print(f)
        sys.exit(0)
    print(__doc__, file=sys.stderr)
    sys.exit(2)
