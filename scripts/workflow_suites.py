#!/usr/bin/env python3
"""A pull request that edits a workflow can add suites, never drop one (30 Nov 2026 dev add-on, section 96, row 179's
bigger change, HB-124; guard 397).

GitHub runs a pull request's checks from the workflow files as the pull request has them, so a pull request that edits
.github/workflows/ could switch off the very suite that would have caught it. So, for a pull request that touches
.github/workflows/, this works out which suites the BASE revision's own filters select for the files the pull request
changes (on.pull_request and on.push: branches, paths, paths-ignore), and fails when the HEAD revision drops any of
them:

  - a workflow file the base selects is gone;
  - the head's filters no longer select it for those files (a narrowed paths, a new paths-ignore, a dropped event);
  - a job of it is gone, or a command line one of its `run:` steps held is no longer run by that job (a changed line is
    a dropped one and an added one; a step that only grows keeps every line, so it passes).

Adding a workflow, a job or a step is always fine, and so is any change to a workflow the base does not select. Peer
review of the workflow diff stays: this only makes the suites the base selects run on the pull request too.

  workflow_suites.py --self-test                       the fixtures (fixtures/workflow-suites/): drop a job, narrow
                                                       a filter, drop or change a step and remove a file fail; add a
                                                       job passes
  workflow_suites.py BASE_SHA HEAD_SHA [--repo DIR]    read both revisions with git; exit 1 when a suite is dropped

Only reads files and git objects; parses YAML with yaml.safe_load (PyYAML, pinned in the workflow)."""
import json, os, pathlib, re, subprocess, sys

WORKFLOWS = ".github/workflows/"


def load_yaml(text):
    import yaml
    data = yaml.safe_load(text) or {}
    return data if isinstance(data, dict) else {}


def events(doc):
    """{event: its filter mapping} for pull_request and push. YAML reads a bare `on` key as True."""
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        on = {on: {}}
    elif isinstance(on, list):
        on = {e: {} for e in on if isinstance(e, str)}
    elif not isinstance(on, dict):
        return {}
    return {e: (on[e] if isinstance(on[e], dict) else {}) for e in ("pull_request", "pull_request_target", "push") if e in on}


def glob_re(pattern):
    """GitHub's filter glob: ** crosses folders, * and ? stay inside one, [..] is a class."""
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**", i):
            out += ".*"
            i += 2
            if i < len(pattern) and pattern[i] == "/":
                out = out[:-2] + "(?:.*/)?"
                i += 1
            continue
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else c if c in "[]" else re.escape(c)
        i += 1
    return re.compile(f"^{out}$")


def matches(patterns, value):
    """GitHub's ordered include and !exclude list."""
    hit = False
    for p in patterns or []:
        neg = p.startswith("!")
        if glob_re(p[1:] if neg else p).match(value):
            hit = not neg
    return hit


def selected(filters, changed, branch="main"):
    """Whether one event's filters select a run for these changed files into `branch`."""
    branches = filters.get("branches")
    if branches is not None and not matches(branches if isinstance(branches, list) else [branches], branch):
        return False
    if filters.get("branches-ignore") and matches(filters["branches-ignore"], branch):
        return False
    if "paths" in filters:
        return any(matches(filters["paths"], f) for f in changed)
    if "paths-ignore" in filters:
        return any(not matches(filters["paths-ignore"], f) for f in changed)
    return True


def selected_by(doc, changed, branch="main"):
    """The events of a workflow that select these files."""
    return {e for e, f in events(doc).items() if selected(f, changed, branch)}


def run_lines(job):
    """Every command line a job's run: steps hold (blank and comment-only lines left out). A step body can grow; a
    line it held must still be run by that job."""
    out = []
    for step in job.get("steps") or [] if isinstance(job, dict) else []:
        if isinstance(step, dict) and isinstance(step.get("run"), str):
            out += [l.strip() for l in step["run"].splitlines() if l.strip() and not l.strip().startswith("#")]
    return out


def dropped(base, head, changed, branch="main"):
    """[why] for each suite the base selects for `changed` that the head drops. base, head: {file name: YAML text}."""
    out = []
    for name, text in sorted(base.items()):
        try:
            b = load_yaml(text)
        except Exception as error:
            out.append(f"{name}: the base revision's file does not parse ({type(error).__name__}), so its suites cannot be kept")
            continue
        chosen = selected_by(b, changed, branch)
        if not chosen:
            continue
        if name not in head:
            out.append(f"{name}: the base selects it for this change ({', '.join(sorted(chosen))}), and the pull request removes it")
            continue
        try:
            h = load_yaml(head[name])
        except Exception as error:
            out.append(f"{name}: the head revision's file does not parse ({type(error).__name__})")
            continue
        lost = chosen - selected_by(h, changed, branch)
        if lost:
            out.append(f"{name}: its filters no longer select it for this change on {', '.join(sorted(lost))}")
        bj, hj = b.get("jobs") or {}, h.get("jobs") or {}
        for job_id, job in bj.items():
            if job_id not in hj:
                out.append(f"{name}: job {job_id} is removed")
                continue
            kept = set(run_lines(hj[job_id]))
            for command in run_lines(job):
                if command not in kept:
                    out.append(f"{name}: job {job_id} no longer runs: {command[:100]}")
    return out


def git(repo, *args):
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        raise SystemExit(f"git {' '.join(args)}: {done.stderr.strip()[:200]}")
    return done.stdout


def workflows_at(repo, sha):
    names = [p for p in git(repo, "ls-tree", "--name-only", f"{sha}:{WORKFLOWS}").splitlines() if p.endswith((".yml", ".yaml"))] \
        if subprocess.run(["git", "-C", repo, "cat-file", "-e", f"{sha}:{WORKFLOWS}"], capture_output=True).returncode == 0 else []
    return {n: git(repo, "show", f"{sha}:{WORKFLOWS}{n}") for n in names}


def compare(repo, base_sha, head_sha, branch="main"):
    changed = [p for p in git(repo, "diff", "--name-only", f"{base_sha}...{head_sha}").splitlines() if p]
    if not any(p.startswith(WORKFLOWS) for p in changed):
        return changed, []
    return changed, dropped(workflows_at(repo, base_sha), workflows_at(repo, head_sha), changed, branch)


def self_test():
    root = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "workflow-suites"
    bad = 0
    cases = sorted(p for p in root.iterdir() if p.is_dir())
    for case in cases:
        read = lambda d: {p.name: p.read_text() for p in sorted((case / d).glob("*.yml"))} if (case / d).is_dir() else {}
        changed = [l.strip() for l in (case / "changed.txt").read_text().splitlines() if l.strip()]
        want_fail = (case / "want.txt").read_text().strip() == "fail"
        got = dropped(read("base"), read("head"), changed)
        ok = bool(got) == want_fail
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}: {'; '.join(got) or 'nothing dropped'}")
    globs = [(["scripts/**"], "scripts/a/b.py", True), (["scripts/*.py"], "scripts/a/b.py", False), (["**.md", "!README.md"], "README.md", False),
             (["fixtures/x/**"], "fixtures/x/a.json", True)]
    for patterns, value, want in globs:
        if matches(patterns, value) != want:
            bad += 1
            print(f"FAIL glob {patterns} on {value}")
    print(f"workflow suites self-test: {len(cases) + len(globs) - bad} of {len(cases) + len(globs)}")
    return 1 if bad or not cases else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) >= 2 and not argv[0].startswith("-"):
        repo = argv[argv.index("--repo") + 1] if "--repo" in argv else "."
        changed, found = compare(repo, argv[0], argv[1])
        print(json.dumps({"changed": len(changed), "workflows_changed": [p for p in changed if p.startswith(WORKFLOWS)], "dropped": found}, indent=2))
        return 1 if found else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
