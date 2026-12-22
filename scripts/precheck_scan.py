#!/usr/bin/env python3
"""BF-7's daily scan (16 Dec 2026 add-on; built 22 Dec 2026): no build step of the host breaks a tool that passed.

Since BF-7 the host tests a step's files on a candidate commit before they land (self-test.yml's `precheck`), and a
step the runner could not test in time lands with its commit line marked "[self-test not run before commit]". So a tool
whose self-test passed, was changed by an unmarked host step, and failed on the first run after it is a step that
landed without its test, or whose test did not see what the runner saw. Each one is a finding.

Read from this repository's own history of results/<repository>/<tool>.json (each run's last version of its record) and
the agent repository's commits under tools/<tool>/ between the two commits the runs tested:

  pass, then fail, with an unmarked host commit between     a finding
  the same with one of those commits marked                 the runner was away: listed as marked, not a finding
  no host commit between (only the runner's own copy of     not a step: the run changed, not the tool
  its output, or a person's commit)
  the step landed before the first record under prechecks/  BF-7 was not on yet: listed as history, not a finding

Until the agents service's BUILD_PRECHECK is on there is no record under prechecks/, so every row is history.

    python3 scripts/precheck_scan.py [--since YYYY-MM-DD] [--judge-days N] CLONE...   # clones of hivepunk-<n>
    python3 scripts/precheck_scan.py --self-test                                       # made-up repositories, no network

Exit 0 with no finding, 1 with any, 2 when a repository could not be read.
"""
import datetime
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from git_history import git, is_shallow, judged, ts  # noqa: E402

MARK = "[self-test not run before commit]"
HOST = "hivemindos-agent-repos[bot]"
OUTPUT = "SELFTEST_OUTPUT.md"
SINCE_DAYS = 14


def outcome(record):
    """"passed" or "failed" for a run's record, or None when it is neither (not judged yet, no self-test)."""
    if record.get("result") in ("failure", "failed") or record.get("verdict") == "failed":
        return "failed"
    return "passed" if record.get("verdict") == "passed" else None


def records(root, repo):
    """{tool: [record]} oldest first, one a run: each run's last version of results/<repo>/<tool>.json."""
    folder, versions = f"results/{repo}", []
    for line in git(root, "log", "--reverse", "--raw", "--no-abbrev", "--no-renames", "--format=", "--", folder).splitlines():
        if line.startswith(":"):
            meta, _, path = line.partition("\t")
            oid = meta.split()[3]
            if path.endswith(".json") and set(oid) != {"0"}:
                versions.append((os.path.basename(path)[:-5], oid))
    if not versions:
        return {}
    out = subprocess.run(["git", "-C", root, "cat-file", "--batch"], input="".join(f"{o}\n" for _, o in versions).encode(), capture_output=True, timeout=600, check=True).stdout
    found, at = {}, 0
    for tool, _ in versions:
        end = out.index(b"\n", at)
        size = int(out[at:end].split()[2])
        body, at = out[end + 1:end + 1 + size], end + 2 + size
        try:
            record = json.loads(body)
        except ValueError:
            continue
        if isinstance(record, dict) and record.get("sha"):
            found.setdefault(tool, {})[str(record.get("run") or record.get("at"))] = record
    return {tool: list(runs.values()) for tool, runs in found.items()}


def steps(clone, tool, old, new):
    """The host's commits that changed the tool between two commits: [(hash, at, subject)], its output copy left out."""
    text = git(clone, "log", "--format=%x01%H%x09%cI%x09%an%x09%s", "--name-only", f"{old}..{new}", "--", f"tools/{tool}/")
    out = []
    for block in text.split("\x01")[1:]:
        head, *files = block.splitlines()
        h, at, author, subject = head.split("\t", 3)
        if author == HOST and any(f.strip() and os.path.basename(f) != OUTPUT for f in files):
            out.append((h, at, subject))
    return out


def precheck_since(root):
    """When the first record under prechecks/ was written, or None while there is none."""
    first = git(root, "log", "--reverse", "--format=%cI", "--", "prechecks").split()
    return ts(first[0]) if first else None


def scan(root, clone, since):
    """[row] for each pass then fail with a host step between, failed at or after `since`."""
    repo, on, rows = os.path.basename(os.path.normpath(clone)), precheck_since(root), []
    for tool, runs in sorted(records(root, repo).items()):
        last = None
        for run in runs:
            got = outcome(run)
            if got is None:
                continue
            if got == "failed" and last and last["sha"] != run["sha"] and ts(run["at"]) >= since:
                between = steps(clone, tool, last["sha"], run["sha"])
                if between:
                    before = on is None or ts(between[0][1]) < on
                    kind = "history" if before else "marked" if any(MARK in s for _, _, s in between) else "finding"
                    rows.append({"kind": kind, "repo": repo, "tool": tool, "at": run["at"], "passed": last["sha"][:7], "failed": run["sha"][:7],
                                 "commits": [h[:7] for h, _, _ in between], "run": run.get("run")})
            last = run if got == "passed" else None
    return rows


SELF_TEST_CASES = 8


def self_test():
    bad = []
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}

    def commit(folder, path, text, subject, at, author=HOST):
        full = os.path.join(folder, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as out:
            out.write(text)
        subprocess.run(["git", "-C", folder, "add", path], check=True, env=env)
        who = {f"GIT_{r}_{k}": v for r in ("AUTHOR", "COMMITTER") for k, v in (("NAME", author), ("EMAIL", "t@example.invalid"), ("DATE", at))}
        subprocess.run(["git", "-C", folder, "commit", "--quiet", "-m", subject], check=True, env={**env, **who})
        return git(folder, "rev-parse", "HEAD").strip()

    with tempfile.TemporaryDirectory() as top:
        root, clone = os.path.join(top, "bee-self-test"), os.path.join(top, "hivepunk-1")
        for folder in (root, clone):
            os.makedirs(folder)
            subprocess.run(["git", "init", "--quiet", folder], check=True, env=env)
        n = [0]

        def run(tool, sha, result, day, folder="results", judged_too=True):
            n[0] += 1
            record = {"repo": "hivepunk-1", "tool": tool, "result": "success" if result == "passed" else "failure", "sha": sha, "at": f"2026-12-{day:02d}T12:00:00Z", "run": f"https://example.invalid/{n[0]}"}
            path = f"{folder}/hivepunk-1/{tool}.json"
            commit(root, path, json.dumps(record), "run", record["at"])
            if judged_too and result == "passed":
                commit(root, path, json.dumps({**record, "verdict": "passed"}), "verdict", record["at"])

        def tool(name, day, mark="", author=HOST, output_only=False, again=True):
            first = commit(clone, f"tools/{name}/a.py", "1", f"{name}: a.py (Build)", f"2026-12-{day:02d}T01:00:00Z")
            run(name, first, "passed", day)
            path = f"tools/{name}/{OUTPUT if output_only else 'a.py'}"
            second = commit(clone, path, "2", f"{name}: a.py (Change){mark}", f"2026-12-{day + 1:02d}T01:00:00Z", author)
            run(name, second, "failed" if again else "passed", day + 1)

        tool("before-it-was-on", 2)
        run("any", "0" * 40, "passed", 5, folder="prechecks")
        tool("broken", 10)
        tool("marked", 10, mark=f" {MARK}")
        tool("by-a-person", 10, author="A person")
        tool("only-its-output", 10, output_only=True)
        tool("still-passes", 10, again=False)
        # Failed already before the step: the step did not break it.
        a = commit(clone, "tools/was-failing/a.py", "1", "was-failing: a.py (Build)", "2026-12-10T01:00:00Z")
        run("was-failing", a, "failed", 10)
        run("was-failing", commit(clone, "tools/was-failing/a.py", "2", "was-failing: a.py (Fix)", "2026-12-11T01:00:00Z"), "failed", 11)
        got = {r["tool"]: r["kind"] for r in scan(root, clone, ts("2026-12-01T00:00:00Z"))}
        want = {"before-it-was-on": "history", "broken": "finding", "marked": "marked"}
        for name in ("before-it-was-on", "broken", "marked", "by-a-person", "only-its-output", "still-passes", "was-failing"):
            if got.get(name) != want.get(name):
                bad.append(f"{name}: got {got.get(name)}, want {want.get(name)}")
        if any(r["tool"] == "broken" for r in scan(root, clone, ts("2026-12-12T00:00:00Z"))):
            bad.append("a failure before --since is not read")
    for line in bad:
        print("FAIL:", line)
    print(f"precheck scan self-test: {SELF_TEST_CASES - len(bad)} of {SELF_TEST_CASES} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    since, judge_days, clones, it = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=SINCE_DAYS), None, [], iter(argv)
    for a in it:
        if a == "--since":
            since = ts(f"{next(it)}T00:00:00Z")
        elif a == "--judge-days":
            judge_days = int(next(it))
        else:
            clones.append(a)
    if not clones:
        print(__doc__)
        return 2
    root, rows, unread = os.path.join(HERE, ".."), [], 0
    if is_shallow(root):
        print("precheck scan: this repository's history is not here (a shallow clone), so no earlier run can be read", file=sys.stderr)
        return 2
    for clone in clones:
        try:
            rows += scan(root, clone, since)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            unread += 1
            print(f"could not read {clone}: {error}", file=sys.stderr)
    findings, older = judged([r for r in rows if r["kind"] == "finding"], judge_days)
    for r in rows:
        print(f"{'FINDING' if r in findings else 'older finding' if r in older else r['kind']} {r['repo']} tools/{r['tool']}: passed at {r['passed']}, failed at {r['failed']} "
              f"({r['at']}) after {', '.join(r['commits'])} {r['run'] or ''}".rstrip())
    on = precheck_since(root)
    count = {k: sum(1 for r in rows if r["kind"] == k) for k in ("marked", "history")}
    print(f"precheck scan: {len(findings)} tools broken by an unmarked host step, {len(older)} older, {count['marked']} marked, {count['history']} from before the precheck "
          f"({'on since ' + on.date().isoformat() if on else 'not on yet: no record under prechecks/'}), {len(clones)} repositories")
    return 2 if unread else 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
