#!/usr/bin/env python3
"""Remove this listing, honoured at the source within hours (dev update 2026-11-27 row 134, §70.8 D, guards 298 and
311). Every 6 hours, outside-removals.yml reads bee-scouts issues titled exactly "HiveOS Evidence Lab removal:
<owner>/<repo>" and honours one when its author is the repository's owner, a public member of the owner organisation,
or the repository's .well-known/hiveos-claim.txt on its default branch holds the entry's claim nonce (the same rule as
core evidence-lab-outside.ts evidenceLabOutsideRemovalHonoured). An honoured removal:

  - takes the entry out of outside/seed.json and deletes outside/results/<owner>__<repo>.json (nothing runs it again;
    git keeps the history: no published line is edited, the listing is withdrawn);
  - appends a dated withdrawal to outside/withdrawn.json: the repository's hash (sha256 of
    "hiveos-evidence-lab-withdrawn:<owner/repo lower-case>"), when it was asked and when it was withdrawn, and the
    issue. Never the name: the Lab shows only "n removed at the operator's request".

The Lab's own decision (row 208, 5 Dec) goes the same way, by hand or by outside-removals.yml's workflow_dispatch with
`repo` and `reason`: the entry leaves seed.json, its results file is deleted, and the withdrawal goes to
outside/lab_withdrawn.json (a hash, the day, by "the Lab" and the reason in words that name no repository), kept apart
from withdrawn.json so "n removed at the operator's request" stays true. Every reader of withdrawn hashes
(outside_record.load_withdrawn) reads both, so the batch never re-adds it and the seed never runs it. The corrections
page says it by count and reason (core evidence-lab-disclosure.ts EVIDENCE_LAB_DISCLOSURE_CORRECTIONS).

A withdrawn repository comes back only through a new claim: the weekly batch and the seed run refuse its hash, and a
listing again needs the operator's claim (the claim file) and someone to add it on purpose, with the withdrawal entry
removed in the same commit.

  outside_removals.py run          in the current directory (GITHUB_TOKEN is used for GitHub's read limits when set)
  outside_removals.py lab OWNER/REPO --reason WORDS   the Lab's own decision (row 208), in the current directory
  outside_removals.py --self-test  fixtures/outside-removals/responses.json stands in for every read

Runs no outside code; reads public issues, memberships and one file per repository."""
import datetime, json, os, pathlib, re, sys, urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import outside_record  # noqa: E402
from outside_batch import GH, RAW, Reader  # noqa: E402

ORG = os.environ.get("GITHUB_REPOSITORY_OWNER", "HivemindOS-Agents")
TITLE = "HiveOS Evidence Lab removal: "


def search_url(org):
    q = f'repo:{org}/bee-scouts in:title "HiveOS Evidence Lab removal"'
    return f"{GH}/search/issues?q={urllib.parse.quote(q)}&per_page=100"


def honoured(reader, repo, author):
    owner = repo.split("/")[0]
    if author.lower() == owner.lower():
        return "the repository's owner"
    status, _ = reader.get(f"{GH}/orgs/{owner}/public_members/{urllib.parse.quote(author)}")
    if status == 204:
        return "a public member of its organisation"
    status, body = reader.get(f"{RAW}/{repo}/HEAD/.well-known/hiveos-claim.txt")
    if status == 200 and outside_record.claim_nonce(repo) in body.split():
        return "the claim file"
    return None


def run(reader, root=".", now=None, org=ORG):
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    seed_path, w_path = root / "outside" / "seed.json", root / "outside" / "withdrawn.json"
    seed = json.loads(seed_path.read_text())
    try:
        withdrawn = json.loads(w_path.read_text())
    except (OSError, ValueError):
        withdrawn = {"v": 1, "entries": []}
    done = {e.get("repo_sha256") for e in withdrawn["entries"]}
    found = reader.json(search_url(org))
    if found is None:
        print("the removal issues could not be read", file=sys.stderr)
        return None
    by_repo = {e["repo"].lower(): e for e in seed["entries"]}
    out = []
    for item in sorted(found.get("items", []), key=lambda i: str(i.get("created_at") or "")):
        title, author = str(item.get("title") or "").strip(), str((item.get("user") or {}).get("login") or "")
        if not title.startswith(TITLE) or not author:
            continue
        entry = by_repo.get(title[len(TITLE):].lower())
        # The title must name the listed repository exactly (the core rule compares the whole title).
        if not entry or title != TITLE + entry["repo"] or outside_record.withdrawn_hash(entry["repo"]) in done:
            continue
        why = honoured(reader, entry["repo"], author)
        if not why:
            continue
        h = outside_record.withdrawn_hash(entry["repo"])
        withdrawn["entries"].append({"repo_sha256": h, "requested_at": item.get("created_at"), "withdrawn_at": outside_record.stamp_of(now),
                                     "issue": item.get("html_url"), "by": why})
        done.add(h)
        seed["entries"] = [e for e in seed["entries"] if e is not entry]
        results = root / "outside" / "results" / f"{entry['repo'].replace('/', '__')}.json"
        if results.exists():
            results.unlink()
        out.append(h)
    if out:
        seed_path.write_text(json.dumps(seed, indent=2) + "\n")
        w_path.write_text(json.dumps(withdrawn, indent=2) + "\n")
    return out


LAB_REASON = re.compile(r"^[A-Za-z0-9 ,.;:()'-]{8,200}$")


def lab_withdraw(root, repo, reason, now=None):
    """Row 208: the Lab withdraws a listed entry by its own decision. Returns its hash, or None when it is not listed
    or is already withdrawn. Raises ValueError for a reason that is not plain words or that names a repository."""
    if not LAB_REASON.match(reason or "") or re.search(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", reason):
        raise ValueError("the reason is plain words, 8 to 200 characters, naming no repository")
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    seed_path, lab_path = root / "outside" / "seed.json", root / "outside" / "lab_withdrawn.json"
    seed = json.loads(seed_path.read_text())
    entry = next((e for e in seed["entries"] if e["repo"].lower() == repo.lower()), None)
    h = outside_record.withdrawn_hash(repo)
    if not entry or h in outside_record.load_withdrawn(root):
        return None
    try:
        lab = json.loads(lab_path.read_text())
    except (OSError, ValueError):
        lab = {"v": 1, "about": "Outside entries the HiveOS Evidence Lab withdrew by its own decision (row 208): a hash, never the name.", "entries": []}
    lab["entries"].append({"repo_sha256": h, "withdrawn_at": outside_record.stamp_of(now), "by": "the Lab", "reason": reason})
    seed["entries"] = [e for e in seed["entries"] if e is not entry]
    results = root / "outside" / "results" / f"{entry['repo'].replace('/', '__')}.json"
    if results.exists():
        results.unlink()
    seed_path.write_text(json.dumps(seed, indent=2) + "\n")
    lab_path.write_text(json.dumps(lab, indent=2) + "\n")
    return h


def self_test():
    import shutil, tempfile
    base = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "outside-removals"
    fixtures = json.loads((base / "responses.json").read_text())
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    d = pathlib.Path(tempfile.mkdtemp(prefix="outside-removals-"))
    shutil.copytree(base / "outside", d / "outside")
    now = datetime.datetime(2026, 12, 1, 6, 0, tzinfo=datetime.timezone.utc)
    got = run(Reader(fixtures), d, now, org="HivemindOS-Agents")
    seed = {e["repo"] for e in json.loads((d / "outside" / "seed.json").read_text())["entries"]}
    want_gone = {"owner-asks/tool", "member-asks/tool", "claim-asks/tool"}
    ok(len(got) == 3 and not (seed & want_gone), f"owner, public member and claim file are honoured: {got}, left {sorted(seed)}")
    ok({"stranger-asks/tool", "wrong-title/tool", "already/withdrawn"} <= seed, f"a stranger, a near title and an earlier withdrawal stay as they were: {sorted(seed)}")
    ok(not (d / "outside" / "results" / "owner-asks__tool.json").exists() and (d / "outside" / "results" / "stranger-asks__tool.json").exists(), "the results file goes with the listing")
    text = (d / "outside" / "withdrawn.json").read_text()
    ok(not any(name in text for name in ("owner-asks", "member-asks", "claim-asks")), "withdrawn.json never names the repository")
    w = json.loads(text)["entries"]
    ok(len(w) == 4 and all(e.get("withdrawn_at") and e.get("issue") for e in w), f"each withdrawal is dated with its issue: {w}")
    again = run(Reader(fixtures), d, now, org="HivemindOS-Agents")
    ok(again == [], "a second pass withdraws nothing twice")
    ok(run(Reader({}), d, now, org="HivemindOS-Agents") is None, "issues not read: nothing changes")
    # Row 208: the Lab's own decision. The entry and its results go; lab_withdrawn.json holds the hash and the reason,
    # never the name; withdrawn.json (the operator count) is untouched; the hash is withdrawn for every reader.
    before = (d / "outside" / "withdrawn.json").read_text()
    h = lab_withdraw(d, "Stranger-Asks/tool", "a trading tool, and its README does not describe its code", now)
    seed = {e["repo"] for e in json.loads((d / "outside" / "seed.json").read_text())["entries"]}
    lab_text = (d / "outside" / "lab_withdrawn.json").read_text()
    ok(h and "stranger-asks/tool" not in seed and not (d / "outside" / "results" / "stranger-asks__tool.json").exists(), "a Lab withdrawal takes the entry and its results")
    ok("stranger-asks" not in lab_text and json.loads(lab_text)["entries"][0]["by"] == "the Lab" and (d / "outside" / "withdrawn.json").read_text() == before,
       "lab_withdrawn.json names no repository, and the operator count is untouched")
    ok(h in outside_record.load_withdrawn(d) and lab_withdraw(d, "stranger-asks/tool", "a trading tool, again and again", now) is None, "it is withdrawn for every reader, once")
    cwd = os.getcwd()
    try:
        os.chdir(d)
        code = main(["lab", "wrong-title/tool", "--reason", "a trading tool, and its README contradicts its code"])
    finally:
        os.chdir(cwd)
    ok(code == 0 and outside_record.withdrawn_hash("wrong-title/tool") in outside_record.load_withdrawn(d), f"the lab command line withdraws: exit {code}")
    try:
        lab_withdraw(d, "already/withdrawn", "see other/repo for why", now)
        ok(False, "a reason that names a repository is refused")
    except ValueError:
        ok(True, "")
    shutil.rmtree(d, ignore_errors=True)
    for b in bad:
        print("FAIL", b)
    print(f"outside_removals self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["lab"] and len(argv) == 4 and argv[2] == "--reason":
        try:
            h = lab_withdraw(".", argv[1], argv[3])
        except ValueError as e:
            print(f"refused: {e}", file=sys.stderr)
            return 2
        print("withdrawn by the Lab" if h else "not listed, or already withdrawn: nothing changed")
        return 0 if h else 1
    if argv[:1] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    got = run(Reader(token=os.environ.get("GITHUB_TOKEN")))
    if got is None:
        return 1
    print(f"{len(got)} listing(s) withdrawn")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
