#!/usr/bin/env python3
"""O3 (22 Dec 2026): a new tool names the opportunity it was built for, and is not a near copy of one that exists.

Read from git at each repository's HEAD; nothing in an agent repository is run (commit_gates.py's Tree). Two findings,
on every tool folder whose code first arrived in the 24 hours up to HEAD:

  no_opportunity   No item of the repository's OPPORTUNITIES.md has a line `- Tool: tools/<folder>/`, and neither a file
                   of the folder nor a commit message that touched it names an opportunity id (opp-<agent>-<number>).
  near_copy        Its code is at least NEAR_COPY the same, character by character, as another tool folder's, in any of
                   the repositories given. The comparison is difflib's ratio over each folder's code files joined in
                   path order, after comments, blank lines and leading spaces are taken out. Tests, fixtures, READMEs
                   and data never count: two tools may share a test's shape. Code under MIN_CHARS is too short to judge.
                   One pair is left out (AU-4): a mission's folder and the folder of the agent it was handed to. Both
                   repositories must hold the public intent HivemindOS commits for a builder of that mission, the new
                   one's must name the old folder and its agent, and the new folder must be named for the old one. Any
                   other copy is found as before, also one by the same two agents.

    python3 scripts/tool_origin.py --self-test
    python3 scripts/tool_origin.py [--all] REPO...     # full-history clones (blobless is fine); --all: every folder

Exit 0: nothing found. 1: a finding. 2: a repository could not be read, never a pass.
"""
import datetime
import difflib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tokenize

import commit_gates

NEAR_COPY = 0.90
MIN_CHARS = 400
MAX_CHARS = 60000
WINDOW_HOURS = 24
OPP = re.compile(r"\bopp-\d+-\d+\b")
TOOL_LINE = re.compile(r"^- Tool: tools/([A-Za-z0-9_.-]+)/", re.M)
CODE = (".py", ".mjs", ".js", ".ts", ".sh")
INTENT = re.compile(r"missions/([a-z0-9-]+)/round-\d+-builder\.md")
# The hosted agents service writes these lines (core agent-mission-board.ts agentMissionIntentText).
TAKES_OVER = re.compile(r"^- Takes over: tools/([a-z0-9][a-z0-9_-]*)/ from agent (\d+)$", re.M)
FREE_NAME = re.compile(r"(?:opp-\d+-\d+-)*")
FREE_NAME_MOST = 80
NOT_THE_TOOL = re.compile(r"(?:^|/)(?:self_test|selftest|test_[^/]*|[^/]*_test|[^/]*\.test)\.[a-z]+$|/(?:tests?|fixtures?|nested|node_modules)/", re.I)


def bare(path, text):
    """A code file's text with comments, blank lines and indentation out, so a renamed comment is no new tool."""
    if path.endswith(".py"):
        try:
            kept = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT]
            text = tokenize.untokenize(kept)
        except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
            text = re.sub(r"(?m)^\s*#.*$", "", text)
    elif path.endswith(".sh"):
        text = re.sub(r"(?m)^\s*#.*$", "", text)
    else:
        text = re.sub(r"(?s)/\*.*?\*/", "", re.sub(r"(?m)^\s*//.*$", "", text))
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def code_paths(tree, tool):
    return sorted(p for p in tree.paths if p.startswith(f"tools/{tool}/") and p.endswith(CODE) and not NOT_THE_TOOL.search(p))


def code_of(tree, tool):
    return "\n".join(bare(p, tree.text(p)) for p in code_paths(tree, tool))


def same(a, b):
    """How much two texts share, 0 to 1; the cheap upper bounds first, so most pairs cost nothing."""
    if not a or not b or min(len(a), len(b)) < MIN_CHARS or max(len(a), len(b)) > MAX_CHARS:
        return 0.0
    if a == b:
        return 1.0
    match = difflib.SequenceMatcher(None, a, b, autojunk=False)
    if match.real_quick_ratio() < NEAR_COPY or match.quick_ratio() < NEAR_COPY:
        return 0.0
    return match.ratio()


def new_tools(tree, hours=WINDOW_HOURS):
    """The folders whose first commit is in the window (a folder older than the clone's history is not new)."""
    out = []
    for tool in commit_gates.changed_tools(tree, hours):
        first = commit_gates.git(tree.repo, "log", "--reverse", "--format=%cI", tree.commit, "--", f"tools/{tool}/").split()
        if first and datetime.datetime.fromisoformat(first[0]) >= tree.at - datetime.timedelta(hours=hours):
            out.append(tool)
    return out


def names_opportunity(tree, tool):
    if tree.has("OPPORTUNITIES.md") and tool in TOOL_LINE.findall(tree.text("OPPORTUNITIES.md")):
        return True
    if OPP.search(commit_gates.git(tree.repo, "log", "--format=%B", tree.commit, "--", f"tools/{tool}/")):
        return True
    return any(OPP.search(p) or OPP.search(tree.text(p)) for p in tree.paths if p.startswith(f"tools/{tool}/") and p.endswith((".md", ".py", ".json")))


def missions(name, tree):
    """{mission: {(folder, agent)}}: the missions this repository's agent took as builder, and what each handed to it."""
    out, me = {}, name.rsplit("-", 1)[-1]
    paths = sorted(p for p in tree.paths if INTENT.fullmatch(p))
    tree.prefetch(paths)
    for path in paths:
        text = tree.text(path)
        if text.startswith("# Taken: ") and f"\n- Agent: {me}\n" in text:
            out.setdefault(INTENT.fullmatch(path)[1], set()).update(TAKES_OVER.findall(text))
    return out


def named_for(folder, old):
    """Whether two folders have one name, the items put before it left out (a name is cut at its longest)."""
    rest, was = (name[FREE_NAME.match(name).end():] for name in (folder, old))
    return rest == was or (len(folder) == FREE_NAME_MOST and rest != "" and was.startswith(rest))


def went_on(taken, new, old):
    """Whether `new` is a mission's folder in the hands of the agent it went to, and `old` the one it came from."""
    agent = old[0].rsplit("-", 1)[-1]
    return any((old[1], agent) in handed and mission in taken[old[0]] and named_for(new[1], old[1]) for mission, handed in taken[new[0]].items())


def check(repos, every=False):
    """[{repo, tool, finding, ...}] over the repositories given, each compared with all of them."""
    trees = {os.path.basename(os.path.normpath(r)): commit_gates.Tree(r) for r in repos}
    judged = {name: commit_gates.tool_folders(tree) if every else new_tools(tree) for name, tree in trees.items()}
    if not any(judged.values()):
        return [], judged
    code = {}
    for name, tree in trees.items():
        tools = commit_gates.tool_folders(tree)
        tree.prefetch([p for tool in tools for p in code_paths(tree, tool)])
        for tool in tools:
            code[(name, tool)] = code_of(tree, tool)
    taken = {name: missions(name, tree) for name, tree in trees.items()}
    found, seen = [], set()
    for name, tools in judged.items():
        for tool in tools:
            if not names_opportunity(trees[name], tool):
                found.append({"repo": name, "tool": tool, "finding": "no_opportunity"})
            best = max(((same(code[(name, tool)], text), other) for other, text in code.items()
                        if other != (name, tool) and frozenset((other, (name, tool))) not in seen
                        and not went_on(taken, (name, tool), other) and not went_on(taken, other, (name, tool))), default=(0.0, None))
            if best[0] >= NEAR_COPY:
                seen.add(frozenset((best[1], (name, tool))))
                found.append({"repo": name, "tool": tool, "finding": "near_copy", "of": "/".join(best[1]), "same": round(best[0], 3)})
    return found, judged


def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: {got!r}")

    code = "import sys\n\n\ndef rows(text):\n    # one row a line\n    return [line for line in text.splitlines() if line.strip()]\n\n\n" + \
        "".join(f"def part_{n}(value):\n    return value * {n} + len(str(value))\n\n\n" for n in range(12)) + "if __name__ == '__main__':\n    print(len(rows(sys.stdin.read())))\n"
    other = "import json\n" + "".join(f"class Shape{n}:\n    sides = {n}\n    def area(self, width, height):\n        return width * height / {n + 1}\n" for n in range(9))
    renamed = code.replace("# one row a line", "# counts the rows").replace("part_3", "piece_3")
    old, now = "2026-12-01T00:00:00+00:00", "2026-12-20T10:00:00+00:00"
    with tempfile.TemporaryDirectory() as root:
        a = commit_gates.build(root, "hivepunk-1", [
            (old, "first", {"tools/row-count/row_count.py": code, "tools/row-count/self_test.py": "assert True\n"}),
            (now, "shapes\n\nFor opp-1-7", {"tools/shapes/shapes.py": other})])
        b = commit_gates.build(root, "hivepunk-2", [
            (now, "a row counter", {"tools/line-rows/line_rows.py": renamed, "tools/line-rows/self_test.py": "assert 1\n",
                                    "tools/listed/listed.py": other.replace("Shape", "Form").replace("area", "surface_of_it").replace("sides", "corner_count"),
                                    "OPPORTUNITIES.md": "## opp-2-3 · Rows\n\n- Tool: tools/listed/ · counted steps 1 of 5\n"})])
        found, judged = check([a, b])
        want("only folders new in the window are judged", judged == {"hivepunk-1": ["shapes"], "hivepunk-2": ["line-rows", "listed"]}, judged)
        want("a tool no opportunity names is found; one its commit or OPPORTUNITIES.md names is not",
             [f["tool"] for f in found if f["finding"] == "no_opportunity"] == ["line-rows"], found)
        copies = [f for f in found if f["finding"] == "near_copy"]
        want("a renamed copy in another repository is found once", len(copies) == 1 and copies[0]["tool"] == "line-rows" and copies[0]["of"] == "hivepunk-1/row-count", copies)
        found, judged = check([a, b], every=True)
        want("--all judges every folder", judged["hivepunk-1"] == ["row-count", "shapes"], judged)
        want("--all counts a pair once", len([f for f in found if f["finding"] == "near_copy"]) == 1, found)
    # AU-4: a mission handed from agent 1 to agent 2, and from there to agent 3.
    def intent(agent, *lines, mission="core-rows", head="# Taken: Count rows"):
        return {f"missions/{mission}/round-1-builder.md": "\n".join([head, "", f"- Mission: {mission} (core, round 1)", f"- Agent: {agent}", "- Role: builder", *lines, "- Deliverable: a tool", ""])}

    from_1, item = "- Takes over: tools/row-count/ from agent 1", "opp-2-4-row-count"
    first = {"tools/row-count/row_count.py": code, **intent(1)}

    def copies_of(second, base=first, third=None):
        with tempfile.TemporaryDirectory() as root:
            repos = [commit_gates.build(root, "hivepunk-1", [(old, "first\n\nFor opp-1-1", base)]), commit_gates.build(root, "hivepunk-2", [(now, "goes on\n\nFor opp-2-4", second)])]
            if third:
                repos.append(commit_gates.build(root, "hivepunk-3", [(now, "goes on\n\nFor opp-3-1", third)]))
            return sorted(f"{f['repo']}/{f['tool']}={f['of']}" for f in check(repos, every=True)[0] if f["finding"] == "near_copy")

    copy = ["hivepunk-1/row-count=hivepunk-2/row-count"]
    want("a mission's folder in its next agent's hands is no copy", copies_of({"tools/row-count/row_count.py": renamed, **intent(2, from_1)}) == [])
    want("nor under the free name it was given", copies_of({f"tools/{item}/row_count.py": renamed, **intent(2, from_1)}) == [])
    want("nor two handovers on", copies_of({f"tools/{item}/row_count.py": code, **intent(2, from_1)}, third={
        f"tools/opp-3-1-{item}/row_count.py": renamed, **intent(3, from_1, f"- Takes over: tools/{item}/ from agent 2")}) == [])
    want("with no intent it is a copy", copies_of({"tools/row-count/row_count.py": renamed}) == copy)
    want("an intent that takes nothing over changes nothing", copies_of({"tools/row-count/row_count.py": renamed, **intent(2)}) == copy)
    want("nor one that names another agent", copies_of({"tools/row-count/row_count.py": renamed, **intent(2, "- Takes over: tools/row-count/ from agent 11")}) == copy)
    want("nor one that names another folder", copies_of({"tools/row-count/row_count.py": renamed, **intent(2, "- Takes over: tools/rows/ from agent 1")}) == copy)
    want("nor another agent's intent copied in", copies_of({"tools/row-count/row_count.py": renamed, **intent(3, from_1)}) == copy)
    want("nor a declined one", copies_of({"tools/row-count/row_count.py": renamed, **intent(2, from_1, head="# Declined: Count rows")}) == copy)
    want("nor one of a mission the first agent never built", copies_of({"tools/row-count/row_count.py": renamed, **intent(2, from_1, mission="core-other")}) == copy)
    want("another copy by the same agent is still found", copies_of({f"tools/{item}/row_count.py": renamed, "tools/line-rows/line_rows.py": code, **intent(2, from_1)})
         == ["hivepunk-1/row-count=hivepunk-2/line-rows", f"hivepunk-2/line-rows=hivepunk-2/{item}"])
    want("a cut name is still the old one's", named_for(("opp-2-4-" + "a" * 90)[:80], "a" * 78) and not named_for("opp-2-4-row", "row-count"))
    want("comments alone make no new tool", same(bare("a.py", code), bare("a.py", code.replace("# one row a line", "# x"))) == 1.0)
    want("different tools are not near copies", same(bare("a.py", code), bare("a.py", other)) < NEAR_COPY)
    want("short code is not judged", same("print(1)", "print(1)") == 0.0)
    want("a test file is not the tool", NOT_THE_TOOL.search("tools/x/self_test.py") and not NOT_THE_TOOL.search("tools/x/x.py"))
    for line in bad:
        print("FAIL:", line)
    print(f"tool origin self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    every = argv[:1] == ["--all"]
    repos = argv[1:] if every else argv
    if not repos or repos[0].startswith("-"):
        print(__doc__)
        return 2
    try:
        found, judged = check(repos, every)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"STOP empty_security_setting: a repository could not be read: {error}", file=sys.stderr)
        return 2
    for f in found:
        why = "names no opportunity id" if f["finding"] == "no_opportunity" else f"is {f['same']:.0%} the same as {f['of']}"
        print(f"{f['repo']}: {f['finding']}: tools/{f['tool']}/ {why}", file=sys.stderr)
    print(json.dumps(found, indent=2))
    print(f"tool origin: {len(found)} findings in {sum(map(len, judged.values()))} {'' if every else 'new '}tool folders of {len(judged)} repositories", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
