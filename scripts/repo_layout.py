#!/usr/bin/env python3
"""Guard 281 (27 Nov 2026 dev update, row 117, proposed HB-107): every public agent repository presents as a tools
repository, not a work journal.

The rules are in repo_layout.json, the second copy of the monorepo's hivemind-os/src/shared/hive/core/agent-repo-layout.ts
(agentRepoLayoutProblems and its lists; that repository is private, so the pairing is checked against what the host
writes: tests/test_repo_layout.py renders the lists as the host's .gitattributes and compares them with the file it
wrote to hivepunk-632, and every live run compares them with each host-written .gitattributes it reads). Change both
together. For each repository named hivepunk-* or agent-* in the org's own public listing (security_hygiene.read_org,
never a fixed list), on its default branch:

  no-attributes        no .gitattributes
  journal-unmarked     a journal folder that is there and has no `<dir>/** linguist-documentation` (or -generated) line
  dir-not-allowed      a top-level folder outside the allow list (tools/, .github/ and the journal folders), unmarked
  no-index             README.md has no "## Tools" index
  index-below-links    the index comes after the identity and journal links ("## Links", "## Identity", "## More in
                       this repository")
  index-omits          the index has no line linking ./tools/<name>/ for a tool folder
  no-self-test         a tools/<name>/ folder with no self_test.py and no SELF_TEST_WAIVER.md (the recorded waiver)
  no-health-file       bee-scouts has no health/<n>.json for the agent
  health-fields        its `repo` block omits a ratio field (code_files, code_test_files, code_bytes, docs_files,
                       logs_data_files, media_bytes, code_file_share, code_nonmedia_byte_share), or is not there
  rules-drift          a .gitattributes the host wrote (it starts with the host's header) differs from these rules

Each finding has a level. "enforced" is what the host has already built and runs for an agent at work: a funded
hivepunk-<n> (its health status is not "needs_funding"), every finding except an old tool's missing self-test. "report"
is the rest, with its reason: a paused agent (the host writes no commit to a paused agent, guard 127, so its repository
waits for its next wake), an agent-* repository (no health file and no row 117 writer for them yet), and a tool first
committed before the row's start (repo_layout.json "since", 27 Nov 2026), whose missing self-test is grandfathered
(the guard's text: "a NEW tools/<name>/ directory"), and an index-omits for a tool first committed less than
INDEX_GRACE_HOURS ago (the host writes the index at a High check-in or its daily pass, not when the tool lands; 7 Dec
2026, hivepunk-310's hf-dataset-publish-check turned the enforced check red 40 minutes after it shipped).

    python3 scripts/repo_layout.py --self-test
    python3 scripts/repo_layout.py --org ORG [--scope enforced|report|all] [--save FILE]
    python3 scripts/repo_layout.py --from FILE [--scope enforced|report|all]   # a saved read, judged again

GH_TOKEN, when set, is sent to the GitHub API only (its rate limit); everything read is public. Every finding is
printed; the exit is decided by the --scope ones (enforced when none is named): 0 none, 1 a finding, 2 a listing,
tree, file or health file that could not be read whole (a STOP, never a pass). Read-only; nothing is run.
"""
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import security_hygiene  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RULES_PATH = os.path.join(ROOT, "repo_layout.json")
FIXTURES = os.path.join(ROOT, "fixtures", "repo-layout")
SCOUTS = "bee-scouts"
API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
REPO_NAME = re.compile(r"^(hivepunk-(\d+)|agent-[A-Za-z0-9-]+)$")
PAUSED = "needs_funding"
# The host writes the README's tools index at a High check-in and once a day (the agents service's refreshRepoReadme,
# called from index.ts at a check-in and from the daily path), never when a build step lands a new tools/<name>/ folder.
# A tool whose folder is younger than one daily pass and a margin is waiting for that write, not missed by it: its
# index-omits finding is report-only, with that reason. Older, it is enforced as before.
INDEX_GRACE_HOURS = 26


def rules(path=RULES_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def attributes_text(r):
    """The .gitattributes the host writes (core agentRepoLayoutAttributes), from these rules."""
    return "\n".join([*r["attributesHeader"], *(f"{d}/** linguist-documentation" for d in r["journalDirs"]),
                      *(f"/{f} linguist-documentation" for f in r["journalFiles"]), *(f"/{f} linguist-generated" for f in r["generatedFiles"]), ""])


def marked(folder, attributes):
    return re.search(rf"^{re.escape(folder)}/\*\*\s+linguist-(documentation|generated)\b", attributes or "", re.M) is not None


def encode(name):
    """encodeURIComponent, as the host links each tool in the index."""
    return urllib.parse.quote(name, safe="-_.!~*'()")


def tools_of(paths, r):
    """Every tools/<name>/ folder. A folder holding only files HivemindOS writes itself (repo_layout.json "hostFiles":
    the self-launch intent) is no tool, as the core's agentRepoLayoutTools leaves it out (1 Dec 2026)."""
    host = set(r.get("hostFiles", []))
    own = {p.split("/")[1] for p in paths if p.startswith("tools/") and p.count("/") >= 2 and p.split("/")[1] and p not in host}
    tools = {}
    for p in paths:
        parts = p.split("/")
        if parts[0] != "tools" or len(parts) < 3 or not parts[1] or parts[1] not in own:
            continue
        t = tools.setdefault(parts[1], {"selfTest": False, "waiver": False})
        rest = "/".join(parts[2:])
        t["selfTest"] |= rest == r["selfTest"]
        t["waiver"] |= rest == r["waiverFile"]
    return tools


def dirs_of(paths):
    return sorted({p.split("/")[0] for p in paths if "/" in p})


def problems(paths, readme, attributes, health, old_tools, r, fresh_tools=()):
    """Guard 281's findings for one tree, as the core's agentRepoLayoutProblems, plus the health file and the drift
    check. health: the health file's `repo` block, {} when the file has none, None when there is no file, False when
    the repository has no health file to have. old_tools: the tools/ folders at the row's start (None: unknown, none
    is new). fresh_tools: the tool folders first committed less than INDEX_GRACE_HOURS ago. [{kind, detail, tool?, old?,
    fresh?}]."""
    out = []
    dirs = dirs_of(paths)
    if not attributes:
        out.append({"kind": "no-attributes", "detail": "no .gitattributes"})
    for d in r["journalDirs"]:
        if d in dirs and not marked(d, attributes):
            out.append({"kind": "journal-unmarked", "detail": f"{d}/ is not marked linguist-documentation or linguist-generated"})
    allowed = set(r["codeDirs"]) | set(r["journalDirs"])
    for d in dirs:
        if d not in allowed and not marked(d, attributes):
            out.append({"kind": "dir-not-allowed", "detail": f"{d}/ is a top-level folder outside the allow list and is not marked"})
    if attributes and attributes.startswith(r["attributesHeader"][0] + "\n") and attributes != attributes_text(r):
        out.append({"kind": "rules-drift", "detail": "the host's .gitattributes differs from repo_layout.json: the core's lists and this copy have drifted"})
    text = readme or ""
    index_at = text.find(f"\n{r['indexHeading']}\n")
    links = re.search(r"\n## (" + "|".join(re.escape(h) for h in r["journalLinkHeadings"]) + r")\n", text)
    if index_at < 0:
        out.append({"kind": "no-index", "detail": "README has no tools index"})
    elif links and index_at > links.start():
        out.append({"kind": "index-below-links", "detail": "README's tools index is below the identity and journal links"})
    for name, t in sorted(tools_of(paths, r).items()):
        if index_at >= 0 and f"(./tools/{encode(name)}/)" not in text:
            out.append({"kind": "index-omits", "tool": name, "detail": f"README's tools index omits tools/{name}/",
                        **({"fresh": True} if name in fresh_tools else {})})
        if not t["selfTest"] and not t["waiver"]:
            old = old_tools is None or name in old_tools
            out.append({"kind": "no-self-test", "tool": name, "old": old,
                        "detail": f"tools/{name}/ has no {r['selfTest']} and no recorded waiver ({r['waiverFile']})" + (" (first committed before the row's start)" if old else "")})
    if health is None:
        out.append({"kind": "no-health-file", "detail": "bee-scouts has no health file for it"})
    elif health is not False:
        missing = [f for f in r["healthFields"] if not isinstance(health.get(f), (int, float)) or isinstance(health.get(f), bool)]
        if missing:
            out.append({"kind": "health-fields", "detail": f"its health file's repo block omits {', '.join(missing)}"})
    return out


def level(finding, kind):
    """(level, why) of one finding for a repository of kind funded, paused or agent."""
    if kind == "paused":
        return "report", "paused for funding: the host writes no commit to a paused agent (guard 127)"
    if kind == "agent":
        return "report", "an agent-* repository: no health file and no row 117 writer for it yet"
    if finding["kind"] == "index-omits" and finding.get("fresh"):
        return "report", (f"first committed less than {INDEX_GRACE_HOURS} h ago: the host writes the tools index at its next "
                          "High check-in or daily pass (refreshRepoReadme), not when the tool lands")
    if finding["kind"] == "no-self-test" and finding.get("old"):
        return "report", "grandfathered: first committed before the row's start"
    return "enforced", "a funded agent at work"


# ---------------------------------------------------------------------------------------------------------------- the live read
def get_json(get, url, token):
    status, _, body = get(url, token)
    try:
        return status, (json.loads(body) if status == 200 else None)
    except ValueError:
        return status, None


def read_repo(full, branch, org, r, token, get, now=None):
    """{repo, kind, findings} for one repository, or raises OSError naming what could not be read."""
    name = full.split("/", 1)[1]
    m = REPO_NAME.match(name)
    status, tree = get_json(get, f"{API}/repos/{full}/git/trees/{branch}?recursive=1", token)
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        raise OSError(f"{full} tree (HTTP {status})")
    if tree.get("truncated"):
        raise OSError(f"{full} tree is truncated: a part would be judged as the whole")
    paths = [e["path"] for e in tree["tree"] if isinstance(e, dict) and e.get("type") == "blob" and isinstance(e.get("path"), str)]
    sha = tree.get("sha")
    files = {}
    for path in (".gitattributes", "README.md"):
        if path not in paths:
            files[path] = None
            continue
        status, _, body = get(f"{RAW}/{full}/{branch}/{path}", None)
        if status != 200:
            raise OSError(f"{full}/{path} (HTTP {status})")
        files[path] = body
    status, before = get_json(get, f"{API}/repos/{full}/commits?sha={branch}&until={r['since']}T00:00:00Z&per_page=1", token)
    if not isinstance(before, list):
        raise OSError(f"{full} commits before {r['since']} (HTTP {status})")
    old = set()
    if before:
        status, root = get_json(get, f"{API}/repos/{full}/git/trees/{before[0]['commit']['tree']['sha']}", token)
        if not isinstance(root, dict) or not isinstance(root.get("tree"), list):
            raise OSError(f"{full} tree at {r['since']} (HTTP {status})")
        tools = [e for e in root["tree"] if isinstance(e, dict) and e.get("path") == "tools" and e.get("type") == "tree"]
        if tools:
            status, sub = get_json(get, f"{API}/repos/{full}/git/trees/{tools[0]['sha']}", token)
            if not isinstance(sub, dict) or not isinstance(sub.get("tree"), list):
                raise OSError(f"{full} tools/ at {r['since']} (HTTP {status})")
            old = {e["path"] for e in sub["tree"] if isinstance(e, dict) and e.get("type") == "tree"}
    kind, health = "agent", False
    if m and m.group(2):
        status, _, body = get(f"{RAW}/{org}/{SCOUTS}/main/health/{m.group(2)}.json", None)
        if status == 404:
            health, kind = None, "funded"
        elif status != 200:
            raise OSError(f"{SCOUTS} health/{m.group(2)}.json (HTTP {status})")
        else:
            try:
                data = json.loads(body)
            except ValueError:
                raise OSError(f"{SCOUTS} health/{m.group(2)}.json does not parse")
            if not isinstance(data, dict):
                raise OSError(f"{SCOUTS} health/{m.group(2)}.json is not an object")
            health = data.get("repo") if isinstance(data.get("repo"), dict) else {}
            kind = "paused" if data.get("status") == PAUSED else "funded"
    found = problems(paths, files["README.md"], files[".gitattributes"], health, old, r)
    omitted = [f["tool"] for f in found if f["kind"] == "index-omits"]
    if omitted:
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime((now or time.time()) - INDEX_GRACE_HOURS * 3600))
        fresh = set()
        for tool in omitted:
            status, older = get_json(get, f"{API}/repos/{full}/commits?sha={branch}&path=tools/{encode(tool)}&until={cutoff}&per_page=1", token)
            if not isinstance(older, list):
                raise OSError(f"{full} tools/{tool}/ commits before {cutoff} (HTTP {status})")
            if not older:
                fresh.add(tool)
        found = problems(paths, files["README.md"], files[".gitattributes"], health, old, r, fresh)
    for f in found:
        f["level"], f["why"] = level(f, kind)
    return {"repo": name, "kind": kind, "commit": sha, "tools": len(tools_of(paths, r)), "findings": found}


def read_org(org, r, token=None, get=None):
    """(reports, unread, archived) for every hivepunk-* and agent-* repository in the org's public listing."""
    get = get or security_hygiene.fetch
    repos, archived, why = security_hygiene.read_org(org, token, get)
    if why:
        return [], [why], archived
    reports, unread = [], []
    for full, branch in repos:
        if not REPO_NAME.match(full.split("/", 1)[1]):
            continue
        try:
            reports.append(read_repo(full, branch, org, r, token, get))
        except (OSError, KeyError, TypeError, IndexError) as error:
            unread.append(str(error))
    if not reports and not unread:
        unread.append(f"{org} lists no hivepunk-* or agent-* repository")
    return reports, unread, archived


def deciding(reports, scope):
    return [(rep["repo"], f) for rep in reports for f in rep["findings"] if scope == "all" or f["level"] == scope]


def show(reports, unread, scope, out=sys.stderr):
    for rep in reports:
        n = {lv: sum(1 for f in rep["findings"] if f["level"] == lv) for lv in ("enforced", "report")}
        print(f"{rep['repo']} ({rep['kind']}, {rep['tools']} tools): {n['enforced']} enforced, {n['report']} report", file=out)
        for f in rep["findings"]:
            print(f"  [{f['level']}] {f['kind']}: {f['detail']}" + (f" ({f['why']})" if f["level"] == "report" else ""), file=out)
    for u in unread:
        print(f"STOP could not read {u}", file=out)
    d = deciding(reports, scope)
    print(f"repo layout: {len(reports)} repositories, {sum(len(x['findings']) for x in reports)} findings, {len(d)} decide the exit (scope {scope}), {len(unread)} unread", file=out)


# ---------------------------------------------------------------------------------------------------------------- fixtures
def self_test():
    r, bad = rules(), []
    with open(os.path.join(FIXTURES, "cases.json"), encoding="utf-8") as f:
        data = json.load(f)
    # The host's text as its core writes it since 8 Dec 2026 (P-08 added artifacts/); 632's capture at 7f935b7 is the list before it.
    host = open(os.path.join(FIXTURES, "gitattributes-core-2026-12-08.txt"), encoding="utf-8").read()
    for case in data["cases"]:
        attributes = host if case.get("attributes") == "@host" else case.get("attributes")
        old = set(case["oldTools"]) if case.get("oldTools") is not None else None
        found = problems(case["paths"], case.get("readme"), attributes, case.get("health", False), old, r, set(case.get("freshTools", [])))
        got = sorted([f["kind"], f.get("tool"), level(f, case["kind"])[0]] for f in found)
        want = sorted(list(w) for w in case["want"])
        if got != want:
            bad.append(f"{case['name']}: got {got}, want {want}")
    if attributes_text(r) != host:
        bad.append("repo_layout.json no longer renders the .gitattributes the host wrote to hivepunk-632 at 7f935b7")
    total = len(data["cases"]) + 1
    for line in bad:
        print("FAIL", line)
    print(f"repo layout self-test: {total - len(bad)} of {total} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    org, scope, save, load, it = None, "enforced", None, None, iter(argv)
    for a in it:
        if a == "--org":
            org = next(it)
        elif a == "--scope":
            scope = next(it)
        elif a == "--save":
            save = next(it)
        elif a == "--from":
            load = next(it)
        else:
            print(__doc__)
            return 2
    if scope not in ("enforced", "report", "all") or not (org or load):
        print(__doc__)
        return 2
    if load:
        try:
            with open(load, encoding="utf-8") as f:
                saved = json.load(f)
            reports, unread = saved["repos"], saved["unread"]
        except (OSError, ValueError, KeyError) as error:
            print(f"STOP could not read {load}: {error}", file=sys.stderr)
            return 2
        archived = saved.get("archivedSkipped", [])
    else:
        reports, unread, archived = read_org(org, rules(), os.environ.get("GH_TOKEN"))
    result = {"scope": scope, "repos": reports, "unread": unread, "archivedSkipped": archived}
    if save:
        with open(save, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))
    show(reports, unread, scope)
    return 2 if unread else 1 if deciding(reports, scope) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
