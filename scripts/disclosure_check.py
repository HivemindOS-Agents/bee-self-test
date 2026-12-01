"""Row 183 of the 1 Dec 2026 dev update (guard 407, question 162): the runner runs the disclosure check on every tool
folder it tests, before any tool code, and fails closed.

A target-class folder names its third party in its agent-app.json (`thirdParty`, a string or a list: one folder per third
party, or a list). Such a folder's README.md carries, at its top (after a title line), the exact disclosure for each:

    Unofficial. Made by an AI agent (HivePunk #<n>, HivemindOS). Not affiliated with or endorsed by <Project>.

<n> is the agent's number from its repository's name (hivepunk-<n>). A folder that names no third party is "n/a" and is
never failed. A folder whose agent-app.json says thirdParty but cannot be read, or whose repository name carries no
number, fails: an unknown is never a pass. The host (hivepunkz-agents) reads the result from the runner's record and
closes a target-class build only on "pass" (core agent-opportunity-spotted.ts agentSpottedTargetClose, which holds the
same sentence and the same top-of-README rule; tests/test_disclosure_check.py and the shared
agent-opportunity-leads.test.ts both pin the text, so the two copies cannot drift unseen).

  python3 scripts/disclosure_check.py <tool folder> <repository name> [--json <out>]

Reads only the folder's agent-app.json and README.md; runs nothing. Exit 0 on pass or n/a, 1 on fail.
"""
import json
import os
import re
import sys

TOP_LINES = 3


def disclosure(agent, project):
    return f"Unofficial. Made by an AI agent (HivePunk #{str(agent).strip()}, HivemindOS). Not affiliated with or endorsed by {str(project).strip()}."


def third_parties(folder):
    """The folder's third parties, [] when it names none, or None when it says thirdParty and cannot be read."""
    path = os.path.join(folder, "agent-app.json")
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None if "thirdParty" in text else []
    if not isinstance(data, dict) or "thirdParty" not in data:
        return []
    value = data["thirdParty"]
    names = [value] if isinstance(value, str) else value if isinstance(value, list) else None
    if not names or not all(isinstance(n, str) and n.strip() for n in names):
        return None
    return [n.strip() for n in names]


def readme_top(text, count):
    lines = [line.strip() for line in text.replace("\r", "").split("\n")]
    lines = [line for line in lines if line][:count]
    out = []
    for line in lines:
        line = re.sub(r"^>\s*", "", line)
        bold = re.fullmatch(r"\*\*(.*)\*\*", line)
        out.append(bold.group(1) if bold else line)
    return out


def check(folder, repo):
    projects = third_parties(folder)
    if projects == []:
        return {"v": 1, "applies": False, "result": "n/a", "third_party": [], "reasons": []}
    if projects is None:
        return {"v": 1, "applies": True, "result": "fail", "third_party": [], "reasons": ["agent-app.json names a thirdParty that could not be read"]}
    m = re.fullmatch(r"hivepunk-([1-9][0-9]{0,9})", repo or "")
    if not m:
        return {"v": 1, "applies": True, "result": "fail", "third_party": projects, "reasons": [f"no agent number in the repository name {repo!r}"]}
    try:
        with open(os.path.join(folder, "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
    except OSError:
        return {"v": 1, "applies": True, "result": "fail", "third_party": projects, "reasons": ["no README.md"]}
    top = readme_top(readme, TOP_LINES + len(projects) - 1)
    reasons = [f"the top of the README lacks the exact disclosure for {p}" for p in projects if disclosure(m.group(1), p) not in top]
    return {"v": 1, "applies": True, "result": "fail" if reasons else "pass", "third_party": projects, "reasons": reasons}


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip().splitlines()[-3])
        return 2
    folder, repo = argv[0], argv[1]
    out = argv[argv.index("--json") + 1] if "--json" in argv else None
    result = check(folder, repo)
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            json.dump(result, handle)
    print(f"disclosure: {result['result']}" + (f" ({'; '.join(result['reasons'])})" if result["reasons"] else ""))
    return 1 if result["result"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
