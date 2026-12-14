#!/usr/bin/env python3
"""Guard 307 (27 Nov 2026 dev update, section 74 item 6): a guarded tool (readme_guard.json; today 547's restored
uniswap-v4-upgrade-watch) keeps every file its README names, and its self-test has run on its current files.

  named(readme)     the files a README names: a relative path with an extension (watch.py, data/seed_row.json),
                    outside a URL; a bare word with no extension ("reports") is not a file.
  missing(...)      named files that are not in the tool's folder.
  untested(...)     files of the folder changed since the commit its newest runner record tested, other than the
                    records the host writes after a run (SELFTEST_OUTPUT.md, POST_UPLOAD_CHECK.md), and a README.md
                    whose only change is the host's own opportunity link line (link_only).

Nothing in the tool is run: its self-test runs only in self-test.yml, with no token. This reads its files with git.

    python3 scripts/readme_files.py --self-test
    python3 scripts/readme_files.py --check DIR                  # one tool folder: its README's files
    python3 scripts/readme_files.py --live [--guard readme_guard.json] [--results results]

Exit 0: all hold. 1: a file is missing or a change has not been self-tested. 2: something could not be read.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

URL = re.compile(r"https?://\S+")
NAMED = re.compile(r"(?<![\w./-])((?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_-]*\.(?:py|json|jsonl|md|mjs|js|ts|sh|csv|txt|yml|yaml|toml|parquet))(?![\w/-])")
SKIP = {"README.md"}


def named(readme):
    text = URL.sub(" ", readme or "")
    out = []
    for m in NAMED.finditer(text):
        path = m.group(1)
        if ".." in path.split("/") or path.startswith("/"):
            continue
        if path not in out:
            out.append(path)
    return out


def missing(folder_files, readme):
    have = set(folder_files)
    return [p for p in named(readme) if p not in have and p not in SKIP]


def untested(changed, records):
    return sorted(p for p in changed if os.path.basename(p) not in set(records))


# The host's linker (opportunities_hb060.py LINK_SUBJECT, "HivemindOS linked tools/<x>/ to opp-...") writes one line,
# "opportunity: opp-<n>-<m>", into a tool's README, with a blank line after it. On 12 Dec 2026 (547 c39a4806) it linked
# uniswap-v4-upgrade-watch to opp-547-822, and guard 307 read its own host's line as an untested change: red from then
# on, with nothing the tool could run differently. Only that line is the host's; any other README edit still counts.
LINK_LINE = re.compile(r"^opportunity: opp-[\w-]+\n(?:\n)?", re.M)


def link_only(before, after):
    """True when two READMEs differ only by the host's opportunity link lines."""
    return before != after and LINK_LINE.sub("", before or "") == LINK_LINE.sub("", after or "")


# 8 Dec 2026 (host-checks run 48042549692): the temporary clone's removal failed with "Directory not empty:
# .git/objects" and the check exited 1 with a traceback, no finding. A blob-less clone fetches on `git show`, and git
# may start its automatic maintenance or gc after a fetch, detached, still writing objects while the folder is removed.
# No automatic maintenance or gc runs here, and a removal that still fails does not decide the check.
GIT_QUIET = ["-c", "maintenance.auto=false", "-c", "maintenance.autoDetach=false", "-c", "gc.auto=0", "-c", "gc.autoDetach=false"]


def git(*args, cwd=None):
    return subprocess.run(["git", *GIT_QUIET, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def live(guard_path, results_dir):
    with open(guard_path, encoding="utf-8") as f:
        guard = json.load(f)
    owner = os.environ.get("GITHUB_REPOSITORY_OWNER", "HivemindOS-Agents")
    problems, unread = [], []
    for one in guard.get("tools") or []:
        repo, tool = one["repo"], one["tool"]
        record_path = os.path.join(results_dir, repo, f"{tool}.json")
        try:
            with open(record_path, encoding="utf-8") as f:
                record = json.load(f)
        except (OSError, ValueError):
            unread.append(f"{repo} {tool}: no runner record at {record_path}")
            continue
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            try:
                git("clone", "--quiet", "--filter=blob:none", "--no-checkout", f"https://github.com/{owner}/{repo}.git", tmp)
                files = [line[len(f"tools/{tool}/"):] for line in git("ls-tree", "-r", "--name-only", "HEAD", f"tools/{tool}/", cwd=tmp).splitlines()]
                readme = git("show", f"HEAD:tools/{tool}/README.md", cwd=tmp) if "README.md" in files else ""
                tested = str(record.get("sha") or "")
                changed = git("diff", "--name-only", tested, "HEAD", "--", f"tools/{tool}/", cwd=tmp).split() if re.fullmatch(r"[0-9a-f]{40}", tested) else None
                if changed and f"tools/{tool}/README.md" in changed:
                    try:
                        before = git("show", f"{tested}:tools/{tool}/README.md", cwd=tmp)
                    except subprocess.CalledProcessError:
                        before = None
                    if before is not None and link_only(before, readme):
                        changed.remove(f"tools/{tool}/README.md")
            except subprocess.CalledProcessError as error:
                unread.append(f"{repo} {tool}: git {error.cmd[1]} failed: {(error.stderr or '').strip()[:160]}")
                continue
        if not files:
            problems.append(f"guard 307: {repo} tools/{tool}/ is gone")
            continue
        if not readme:
            problems.append(f"guard 307: {repo} tools/{tool}/ has no README.md")
        for path in missing(files, readme):
            problems.append(f"guard 307: {repo} tools/{tool}/{path} is named in its README and is not in the folder")
        if changed is None:
            unread.append(f"{repo} {tool}: its runner record names no tested commit")
        else:
            left = untested([p[len(f'tools/{tool}/'):] for p in changed], guard.get("records") or [])
            if left:
                problems.append(f"guard 307: {repo} tools/{tool}/ changed since its self-test at {tested[:7]} ({', '.join(left[:8])}), and has not been self-tested since")
        if record.get("result") != "success":
            problems.append(f"guard 307: {repo} tools/{tool}/'s newest self-test is {record.get('result')!r}, not a pass")
    return problems, unread


README_547 = """## Exact Hugging Face publish set

Dataset: hivepunk-547-db38b7a4/uniswap-v4-upgrade-watch
Live URL: https://huggingface.co/datasets/hivepunk-547-db38b7a4/uniswap-v4-upgrade-watch
- README.md (this file)
- data/seed_row.json
Everything else in this folder (watch.py, hf_manifest.py, self_test.py,
ARTIFACTS.md, GOAL.md, reports, publish-self.py) is NOT uploaded.
~~~bash
python3 watch.py data/seed_row.json
~~~
"""
README_547_TESTED = "# uniswap-v4-hollow-hook (opp-547-39)\n\n## What it does\n\nDraft ProtoHook plugin stub for Hollow's Ethereum Uniswap v4 pool,\n"
README_547_LINKED = "# uniswap-v4-hollow-hook (opp-547-39)\n\nopportunity: opp-547-822\n\n## What it does\n\nDraft ProtoHook plugin stub for Hollow's Ethereum Uniswap v4 pool,\n"
FILES_547 = ["README.md", "ARTIFACTS.md", "GOAL.md", "SELFTEST_OUTPUT.md", "data/seed_row.json", "hf_manifest.py", "publish-self.py", "self_test.py", "watch.py", "verify_upload.py"]


def self_test():
    cases = [
        ("547's README names its files, not its URL or the bare word 'reports'",
         named(README_547) == ["README.md", "data/seed_row.json", "watch.py", "hf_manifest.py", "self_test.py", "ARTIFACTS.md", "GOAL.md", "publish-self.py"]),
        ("547's folder as restored on 26 Nov holds every named file", missing(FILES_547, README_547) == []),
        ("a change that drops hf_manifest.py fails", missing([f for f in FILES_547 if f != "hf_manifest.py"], README_547) == ["hf_manifest.py"]),
        ("the host's own record after a pass is not an untested change", untested(["SELFTEST_OUTPUT.md"], ["SELFTEST_OUTPUT.md", "POST_UPLOAD_CHECK.md"]) == []),
        ("an edit to watch.py after the run is", untested(["watch.py", "SELFTEST_OUTPUT.md"], ["SELFTEST_OUTPUT.md"]) == ["watch.py"]),
        ("a path out of the folder is never a named file", named("see ../other/x.py and /etc/passwd.txt") == []),
        # 547 c39a4806, 12 Dec 2026: the host linked the tool to opp-547-822 after its self-test at 26ce544.
        ("the host's opportunity link line alone is not an untested change", link_only(README_547_TESTED, README_547_LINKED)),
        ("an agent's README edit beside the link line still is", not link_only(README_547_TESTED, README_547_LINKED.replace("Draft ProtoHook", "Final ProtoHook"))),
        ("a README with no change at all is not link_only (nothing to drop)", not link_only(README_547_TESTED, README_547_TESTED)),
    ]
    failed = sum(1 for _, ok in cases if not ok)
    for name, ok in cases:
        print(f"{'ok' if ok else 'FAIL'}: {name}")
    print(f"readme files self-test: {len(cases) - failed} of {len(cases)} passed")
    return 1 if failed else 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    if "--check" in argv:
        folder = argv[argv.index("--check") + 1]
        files = [os.path.relpath(os.path.join(b, n), folder) for b, _, ns in os.walk(folder) for n in ns]
        try:
            with open(os.path.join(folder, "README.md"), encoding="utf-8") as f:
                readme = f.read()
        except OSError:
            print("readme files: no README.md")
            return 1
        gone = missing(files, readme)
        print(json.dumps({"named": named(readme), "missing": gone}, indent=2))
        return 1 if gone else 0
    if "--live" in argv:
        guard = argv[argv.index("--guard") + 1] if "--guard" in argv else "readme_guard.json"
        results = argv[argv.index("--results") + 1] if "--results" in argv else "results"
        problems, unread = live(guard, results)
        print(json.dumps({"problems": problems, "unread": unread}, indent=2))
        return 2 if unread else 1 if problems else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
