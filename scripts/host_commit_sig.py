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

For the unsigned changes of the pinned reviews in REVIEWS only (13 reviewed on 17 December 2026, 3 of 22 December), a
separate signed commit of each review records approval after publication. A review cannot cover another commit, even one
with identical file contents, and a new review needs its own pinned digest here, in a signed commit.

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


# Every retrospective review: its file, the sha256 of its bytes and how many commits it names.
REVIEWS = {
    "scripts/host_commit_reviews.json": ("086e71a2a46ce06eb356bc22bee2988988a8f8ba51acb3e619436ae67051f112", 13),
    "scripts/host_commit_reviews_2026_12_22.json": ("145234855de3d4faee2de5ec9d697e36e065516fed983856a5c08ecd753b172e", 3),
}


def approved_history(repo, commit, chs, reviews):
    """Called only after normal Lab trailer verification. Each dedicated review can only be added once."""
    parents = git(repo, "rev-list", "--parents", "-n", "1", commit).split()[1:]
    if len(parents) != 1 or len(chs) != 1 or not chs[0][1]:
        raise host_sig.Unread("expected a standalone review addition")
    path = chs[0][0]
    digest, count = reviews[path]
    diff = git(repo, "diff-tree", "-r", "--no-commit-id", "--no-renames", "--name-status", parents[0], commit)
    if diff != f"A\t{path}\n":
        raise host_sig.Unread("the historical review must be the only change and cannot be replaced")
    raw = git(repo, "cat-file", "blob", chs[0][1])
    if hashlib.sha256(raw.encode()).hexdigest() != digest:
        raise host_sig.Unread("unexpected historical review digest")
    rows = json.loads(raw)["reviews"]
    approved = {r["commit"]: r["guardedChanges"] for r in rows}
    if len(rows) != count or len(approved) != count:
        raise host_sig.Unread(f"expected exactly {count} distinct historical commits")
    return approved


def check(repo, since, keys, rev="HEAD", reviewed=None, reviews=None):
    out, approved, reviews = [], {}, REVIEWS if reviews is None else reviews
    # Newest first. Only ancestors of the signed review can use it. Include first-parent merge changes.
    log = git(repo, "log", "--first-parent", f"--since-as-filter={since.strftime('%Y-%m-%dT%H:%M:%SZ')}",
              "-z", "--format=%H%x00%cI%x00%B", rev, "--", "scripts/", ".github/", "lift/")
    fields = iter(log.split("\0")[:-1])
    for commit, when, message in zip(fields, fields, fields, strict=True):
        if datetime.datetime.fromisoformat(when).astimezone(datetime.timezone.utc) <= since:
            continue
        chs = changes(repo, commit)
        problem = commit_problem(message, chs, keys)
        if any(p in reviews for p, _ in chs):
            if problem:
                raise host_sig.Unread(f"unverified historical review {commit}: {problem}")
            approved.update(approved_history(repo, commit, chs, reviews))
        elif commit in approved and "Lab-Host-Sig:" not in message and dict(chs) == approved[commit]:
            del approved[commit]
            if reviewed is not None:
                reviewed.append(commit)
            continue
        if problem:
            out.append((commit, message.split("\n", 1)[0], problem))
    if approved:
        raise host_sig.Unread("a review names an unsigned commit that is not in this history before it: " + ", ".join(sorted(c[:12] for c in approved)))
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


def review_cases(want):
    """The retrospective reviews, over a throwaway key: what one covers, and every way of stretching it."""
    since, keyid = datetime.datetime(2026, 12, 9, tzinfo=datetime.timezone.utc), "0" * 16
    js = ("const c=require('crypto');const k=c.generateKeyPairSync('ed25519');const t=JSON.parse(require('fs').readFileSync(0,'utf8'));"
          "console.log(JSON.stringify({pub:k.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64'),"
          "sigs:t.map(x=>c.sign(null,Buffer.from(x),k.privateKey).toString('base64'))}))")

    def history(steps, names, edit=None):
        """Commit the steps, review those named, and return what check() says: the subjects found, or its STOP."""
        with tempfile.TemporaryDirectory() as repo:
            clock = [0]

            def commit(message, files):
                for path, text in files.items():
                    os.makedirs(os.path.dirname(os.path.join(repo, path)), exist_ok=True)
                    open(os.path.join(repo, path), "w", newline="").write(text)
                clock[0] += 1
                at = f"2026-12-10T00:{clock[0]:02d}:00Z"
                env = {**os.environ, **{f"GIT_{r}_{k}": v for r in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "t"), ("EMAIL", "t@x"), ("DATE", at))}}
                subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
                subprocess.run(["git", "-C", repo, "commit", "-qm", message], check=True, env=env)
                return git(repo, "rev-parse", "HEAD").strip()

            subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
            commit("start", {"docs/a.md": "a\n"})
            made = {name: commit(name, files) for name, files in steps}
            path = "scripts/review.json"
            rows = [{"commit": made.get(n, "f" * 40), "guardedChanges": dict(changes(repo, made[n])) if n in made else {}} for n in names]
            body = json.dumps({"reviews": rows})
            pinned = {path: (hashlib.sha256(body.encode()).hexdigest(), len(names))}
            files = {path: body, **(edit or {})}
            blobs = [(p, subprocess.run(["git", "-C", repo, "hash-object", "--stdin"], input=t.encode(), capture_output=True, check=True).stdout.decode().strip())
                     for p, t in files.items() if GUARDED.match(p)]
            got = json.loads(subprocess.run(["node", "-e", js], input=json.dumps([commit_text(blobs)]), capture_output=True, text=True, check=True).stdout)
            commit(f"review\n\nLab-Host-Sig: {keyid} {got['sigs'][0]}", files)
            commit("later", {"scripts/later.py": "x = 1\n"})
            try:
                return sorted(s for _, s, _ in check(repo, since, {keyid: got["pub"]}, reviews=pinned))
            except host_sig.Unread as error:
                return f"STOP {error}"

    two = [("first", {"scripts/a.py": "a = 1\n"}), ("second", {"scripts/b.py": "b = 1\n"})]
    got = history(two, ["first", "second"])
    want("a review covers the commits it names, and no later one", got == ["later"], got)
    got = history(two, ["first"])
    want("an unsigned commit the review does not name is still named", got == ["later", "second"], got)
    got = history(two, ["first", "nowhere"])
    want("a review naming a commit that is not there stops", str(got).startswith("STOP a review names"), got)
    got = history(two, ["first", "second"], {"scripts/review.json": json.dumps({"reviews": []})})
    want("a signed review whose bytes are not the pinned ones stops", str(got).startswith("STOP unexpected historical review digest"), got)
    got = history(two, ["first", "second"], {"scripts/c.py": "c = 1\n"})
    want("a review carried beside another change stops", str(got).startswith("STOP expected a standalone"), got)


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
    if shutil.which("node"):
        review_cases(want)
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
