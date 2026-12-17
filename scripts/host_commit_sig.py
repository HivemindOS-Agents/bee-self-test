#!/usr/bin/env python3
"""The harness is the host's: a change to it carries the Evidence Lab key's signature (B-64b, 8 Dec 2026 dev update).

Agent and dev commits to this repository share identities, so a change to what judges the agents (its workflows, its
scripts, and a lift task's tasks and held-out answers) is the host's only when the Lab key signed it. Every commit on
main after this guard's ship time (scripts/guard_ship_times.json, "B-64b") that changes one of

    .github/...   scripts/...   lift/<task>/tasks.json   lift/<task>/held-out.json   lift/<task>/held-out/...

carries a trailer line `Lab-Host-Sig: <key id> <signature>`, where the key id is the README's current or a listed
previous Lab key and the signature verifies over HivemindOS core agent-host-sig.ts agentHostCommitText: the lines
`hiveos-host-sig-v1`, `bee-self-test-commit`, then one `<path> <new blob sha, or - when removed>` per guarded path the
commit changes against its first parent, sorted. A rebase that keeps the blobs keeps the signature. Make it after
staging with

    node scripts/host_commit_sign.mjs    # through an authorized Evidence Lab signer

For the 13 unsigned changes reviewed in December 2026 only, a separate signed commit of the pinned review
records approval after publication. It cannot cover another commit, even one with identical file contents.

    python3 scripts/host_commit_sig.py --self-test    # the fixtures (made with core's own code), no network
    python3 scripts/host_commit_sig.py [REV]          # main's commits since the ship time (default HEAD)

Exit 0 when every such commit is signed or retrospectively approved, 1 for unresolved findings, 2 when something could not be read.
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import guard_ship  # noqa: E402
import host_sig  # noqa: E402
import identity_file  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures", "host-commits", "cases.json")
GUARD = "B-64b"
GUARDED = re.compile(r"^(?:\.github/|scripts/|lift/[^/]+/(?:tasks\.json$|held-out\.json$|held-out/))")
TRAILER = re.compile(r"^Lab-Host-Sig: ([0-9a-f]{16}) ([A-Za-z0-9+/]+={0,2})\s*$", re.M)
ZERO = "0" * 40


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if r.returncode != 0:
        raise host_sig.Unread(f"git {' '.join(args[:2])} failed in {repo}")
    return r.stdout.decode("utf-8", "replace")


def changes(repo, commit):
    """The guarded paths a commit changes against its first parent (all of them for a root commit), with new blobs."""
    parents = git(repo, "rev-list", "--parents", "-n", "1", commit).split()[1:]
    raw = git(repo, "diff-tree", "-r", "--no-commit-id", "--no-renames", "--no-abbrev", "-z", "--raw", *(parents[:1] or ["--root"]), commit)
    parts, out = raw.split("\0"), []
    for i in range(0, len(parts) - 1, 2):
        meta, path = parts[i].split(), parts[i + 1]
        if len(meta) >= 5 and GUARDED.match(path):
            out.append((path, None if meta[3] == ZERO else meta[3]))
    return out


def commit_text(chs):
    """core agentHostCommitText."""
    lines = sorted({f"{p} {b or '-'}" for p, b in chs})
    if not lines or any("\r" in x or "\n" in x for x in lines):
        return None
    return host_sig.sig_text("bee-self-test-commit", lines)


def commit_problem(message, chs, keys):
    """None when the commit changes no guarded path or carries a Lab signature over exactly its guarded changes."""
    if not chs:
        return None
    m = TRAILER.findall(message)
    if not m:
        return "changes " + ", ".join(sorted(p for p, _ in chs)) + " with no Lab-Host-Sig trailer"
    keyid, sig = m[-1]
    if keyid not in keys:
        return f"signed by key {keyid}, which is not the Lab's current or a listed previous key"
    text = commit_text(chs)
    if not text or not host_sig.verify(keys[keyid], text, sig):
        return "its Lab-Host-Sig does not verify over the paths and blobs it changes"
    return None


REVIEW = "scripts/host_commit_reviews.json"
REVIEW_SHA256 = "086e71a2a46ce06eb356bc22bee2988988a8f8ba51acb3e619436ae67051f112"


def approved_history(repo, commit, chs):
    """Called only after normal Lab trailer verification. The dedicated review can only be added once."""
    parents = git(repo, "rev-list", "--parents", "-n", "1", commit).split()[1:]
    if len(parents) != 1 or len(chs) != 1 or not chs[0][1]:
        raise host_sig.Unread("expected a standalone review addition")
    diff = git(repo, "diff-tree", "-r", "--no-commit-id", "--no-renames", "--name-status", parents[0], commit)
    if diff != f"A\t{REVIEW}\n":
        raise host_sig.Unread("the historical review must be the only change and cannot be replaced")
    raw = git(repo, "cat-file", "blob", chs[0][1])
    if hashlib.sha256(raw.encode()).hexdigest() != REVIEW_SHA256:
        raise host_sig.Unread("unexpected historical review digest")
    rows = json.loads(raw)["reviews"]
    approved = {r["commit"]: r["guardedChanges"] for r in rows}
    if len(rows) != 13 or len(approved) != 13:
        raise host_sig.Unread("expected exactly 13 distinct historical commits")
    return approved


def check(repo, since, keys, rev="HEAD", reviewed=None):
    out, approved = [], {}
    # Newest first. Only ancestors of the signed review can use it. Include first-parent merge changes.
    log = git(repo, "log", "--first-parent", f"--since-as-filter={since.strftime('%Y-%m-%dT%H:%M:%SZ')}",
              "-z", "--format=%H%x00%cI%x00%B", rev, "--", "scripts/", ".github/", "lift/")
    fields = iter(log.split("\0")[:-1])
    for commit, when, message in zip(fields, fields, fields, strict=True):
        if datetime.datetime.fromisoformat(when).astimezone(datetime.timezone.utc) <= since:
            continue
        chs = changes(repo, commit)
        problem = commit_problem(message, chs, keys)
        if any(p == REVIEW for p, _ in chs):
            if problem:
                raise host_sig.Unread(f"unverified historical review {commit}: {problem}")
            approved = approved_history(repo, commit, chs)
        elif commit in approved and "Lab-Host-Sig:" not in message and dict(chs) == approved[commit]:
            del approved[commit]
            if reviewed is not None:
                reviewed.append(commit)
            continue
        if problem:
            out.append((commit, message.split("\n", 1)[0], problem))
    if approved:
        raise host_sig.Unread("review does not match the original 13 unsigned commits in this history")
    return out


def live(rev):
    since = guard_ship.ship_time(GUARD)
    keys = identity_file.readme_keys()
    reviewed = []
    found = check(ROOT, since, keys, rev, reviewed)
    for commit in reviewed:
        print(f"{commit} originally unsigned, retrospectively reviewed by the Lab")
    for commit, subject, problem in found:
        print(f"{commit[:12]} {subject[:80]}: {problem}")
    print(f"{len(found)} harness commit(s) since {since:%Y-%m-%d %H:%M}Z without a Lab signature or verified review")
    return 1 if found else 0


def self_test():
    doc = json.load(open(FIXTURES, encoding="utf-8"))
    keys = {doc["keys"][r]["keyid"]: doc["keys"][r]["public_key"] for r in ("current", "previous")}
    since = datetime.datetime.fromisoformat(doc["shipTime"].replace("Z", "+00:00"))
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    for path, ok in [(".github/workflows/a.yml", True), ("scripts/x.py", True), ("lift/t/tasks.json", True), ("lift/t/held-out.json", True),
                     ("lift/t/held-out/1.json", True), ("lift/t/runs/1.json", False), ("lift/t/tasks.json.bak", False), ("README.md", False),
                     ("fixtures/scripts/x", False), ("shadow.json", False)]:
        want(f"{path} is {'guarded' if ok else 'not guarded'}", bool(GUARDED.match(path)) == ok)
    with tempfile.TemporaryDirectory() as repo:
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
        subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
        names = {}
        for c in doc["commits"]:
            for path, content in c["files"].items():
                full = os.path.join(repo, path)
                if content is None:
                    os.remove(full)
                else:
                    os.makedirs(os.path.dirname(full), exist_ok=True)
                    open(full, "w", newline="").write(content)
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            message = c["name"] + ("\n\n" + c["trailer"] if c["trailer"] else "")
            subprocess.run(["git", "-C", repo, "commit", "-qm", message], check=True, env={**env, "GIT_COMMITTER_DATE": c["at"], "GIT_AUTHOR_DATE": c["at"]})
            names[c["name"]] = c["finding"]
        found = {subject for _, subject, _ in check(repo, since, keys)}
        for name, finding in names.items():
            want(f"{name}: {'named' if finding else 'passes'}", (name in found) == finding, sorted(found))
        # The signer builds the same text from what is staged (scripts/host_commit_sign.mjs --text), full blob ids.
        if shutil.which("node"):
            for path, content in {"scripts/a.py": "a4\n", "lift/t/held-out/2.json": "h\n", "README.md": "r9\n"}.items():
                open(os.path.join(repo, path), "w", newline="").write(content)
            os.remove(os.path.join(repo, "scripts/c.py"))
            subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
            made = subprocess.run(["node", os.path.join(HERE, "host_commit_sign.mjs"), "--text", "--repo", repo], capture_output=True, text=True).stdout
            subprocess.run(["git", "-C", repo, "commit", "-qm", "staged"], check=True, env={**env, "GIT_COMMITTER_DATE": "2026-12-10T00:00:00Z", "GIT_AUTHOR_DATE": "2026-12-10T00:00:00Z"})
            head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
            want("the signer's text is the checker's", made == commit_text(changes(repo, head)) + "\n" and " -\n" in made and re.search(r" [0-9a-f]{40}\n", made), made)
        stranger = {**keys, doc["keys"]["stranger"]["keyid"]: doc["keys"]["stranger"]["public_key"]}
        want("another key listed as previous verifies", "signed by another key" not in {s for _, s, _ in check(repo, since, stranger)})
        want("without the previous key its commit is named", "held-out answers, signed by the previous key" in {s for _, s, _ in check(repo, since, {k: v for k, v in keys.items() if k == doc["keys"]["current"]["keyid"]})})
    print(f"{cases - len(bad)} of {cases} host_commit_sig cases pass")
    for b in bad:
        print("FAIL " + b)
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] and argv[0].startswith("-"):
        print(__doc__)
        return 2
    try:
        return live(argv[0] if argv else "HEAD")
    except (host_sig.Unread, identity_file.Unread, guard_ship.NoShipTime) as error:
        print(f"STOP {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
