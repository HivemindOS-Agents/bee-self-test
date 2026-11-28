#!/usr/bin/env python3
"""Guard 305 (27 Nov 2026 dev update, section 74 item 4; extends 25 Nov guard 222 to MONITOR.md) with guard 313's
wording clause: no template says "Holder-directed" or puts a holder step (an approval, review, sign-off, signature,
permission or "go" that ordinary work waits on or needs) in front of an agent's work, and none makes a package, the Lab
or a scoreboard target a gate on work. A sentence that says there is none ("Nothing waits for a holder go") passes.

The templates the agents service writes from its code (AUTONOMY rules, PLAYBOOK's fixed sections, GOAL, SKILL, the
settings words, /docs/autonomy) are linted in the hivemindos repository by the same patterns
(hivemind-os/src/shared/hive/core/autonomy-holder-settings.ts autonomyHolderStepLint; its test is
tests/autonomy-holder-settings.test.ts). This file is the second copy, for what lives outside it: bee-scouts'
MONITOR.md and templates/, and each agent repository's AUTONOMY.md, PLAYBOOK.md, GOAL.md and SKILL.md files. Keep
the two pattern lists the same.

    python3 scripts/holder_wording.py --self-test
    python3 scripts/holder_wording.py --scouts DIR            # a checkout of bee-scouts: MONITOR.md and templates/
    python3 scripts/holder_wording.py --trees DIR...          # checkouts of hivepunk-<n>

Exit 0: none found. 1: a holder step. 2: a file named could not be read (never a pass). It blocks the host's merge,
never an agent.
"""
import json
import os
import re
import sys

PATTERNS = [
    r"\bholder[- ]directed\b",
    r"\b(?:waits?|waiting|held|holds?) (?:for|on|until) (?:its|the|their|your|a) (?:holder|owner)(?:'s|s')? [\"“]?(?:go|ok|okay|yes|approval|review|sign-?off|permission|signature)\b",
    r"\b(?:needs?|requires?|must (?:have|get)) (?:its|the|their|your|a) (?:holder|owner)(?:'s|s')? [\"“]?(?:go|ok|okay|approval|review|sign-?off|go-ahead|permission|signature)\b",
    r"\b(?:holder|owner)(?:'s|s')? (?:approval|sign-?off|go-ahead|review|permission|signature) (?:is )?(?:needed|required)\b",
    r"\b(?:approved|reviewed|signed off) by (?:its|the|their|your) (?:holder|owner)\b",
    r"\bonly (?:after|once|when) (?:its|the|their|your) (?:holder|owner) (?:approves|reviews|signs|says go|agrees)\b",
    r"\b(?:work|building|shipping|re-runs?) (?:waits?|is held|stops?|pauses?) (?:for|until|on) (?:a|an|the|its) (?:package|subscription|scoreboard|daily target|evidence lab)\b",
    r"\b(?:a )?missed (?:daily |scoreboard )?targets? (?:stops?|blocks?|pauses?|parks?)\b",
]
STEP = [re.compile(p, re.I) for p in PATTERNS]
DIRECTED = STEP[0]
NEGATION = re.compile(r"\b(?:no|never|not|nothing|none|without|isn't|doesn't|don't|aren't|won't)\b", re.I)
AGENT_FILES = ("AUTONOMY.md", "PLAYBOOK.md", "GOAL.md", "MONITOR.md")


def sentences(text):
    text = re.sub(r"([.!?])\s+", r"\1\n", (text or "").replace("\r", ""))
    return [s.strip() for s in text.split("\n") if s.strip()]


def lint(text):
    """Each sentence that puts a holder step before ordinary work."""
    return [s for s in sentences(text) if any(p.search(s) for p in STEP) and not (NEGATION.search(s) and not DIRECTED.search(s))]


def file_text(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if path.endswith(".json"):
        try:
            data = json.loads(text)
        except ValueError:
            return text
        out = []
        def walk(v):
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)
        walk(data)
        return "\n".join(out)
    return text


def scouts_files(root):
    files = [os.path.join(root, "MONITOR.md")]
    tdir = os.path.join(root, "templates")
    if os.path.isdir(tdir):
        files += [os.path.join(tdir, n) for n in sorted(os.listdir(tdir)) if n.endswith((".md", ".json"))]
    return files


def tree_files(root):
    files = [os.path.join(root, n) for n in AGENT_FILES if os.path.isfile(os.path.join(root, n))]
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        files += [os.path.join(base, n) for n in names if n == "SKILL.md"]
    return files


def check(files):
    problems, unread = [], []
    for path in files:
        try:
            found = lint(file_text(path))
        except OSError as error:
            unread.append(f"{path}: {error.strerror}")
            continue
        problems += [f"{path}: {s[:200]}" for s in found]
    return problems, unread


def self_test():
    cases = [
        ("bee-scouts MONITOR.md line 108 as it read on 27 Nov", "Scan 2026-11-27 08:00 UTC\nHolder-directed: #547, #632\n", 1),
        ("MONITOR.md as 14e4263 left it", "#547: pass\nStopped in settings: #<n>, #<n>\n", 0),
        ("a holder go in front of a build", "It waits for its holder's go before it builds a tool.", 1),
        ("an approval it needs", "A dataset needs the holder's approval before it is published.", 1),
        ("approved by the owner", "Each release is approved by its owner.", 1),
        ("a package as a gate", "Work waits for a package before it starts.", 1),
        ("a missed target as a stop", "A missed daily target stops the agent.", 1),
        ("its denial", 'Nothing waits for a holder "go". No approval needed.', 0),
        ("a question about it", "Does the holder have to approve each action?", 0),
        ("the settings line", "The holder only sets agent settings, and can change them at any time.", 0),
        ("a rule-map text field", json.dumps({"rules": [{"text": "Holder-directed work is listed here."}]}), 1),
    ]
    failed = 0
    for name, text, want in cases:
        got = len(lint(file_text_from(text, name)))
        ok = (got > 0) == (want > 0)
        failed += not ok
        print(f"{'ok' if ok else 'FAIL'}: {name} ({got} found, want {'some' if want else 'none'})")
    print(f"holder wording self-test: {len(cases) - failed} of {len(cases)} passed")
    return 1 if failed else 0


def file_text_from(text, name):
    if name.startswith("a rule-map"):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write(text)
        try:
            return file_text(f.name)
        finally:
            os.unlink(f.name)
    return text


def main(argv):
    if "--self-test" in argv:
        return self_test()
    files = []
    if "--scouts" in argv:
        files += scouts_files(argv[argv.index("--scouts") + 1])
    if "--trees" in argv:
        for root in argv[argv.index("--trees") + 1:]:
            if root.startswith("--"):
                break
            files += tree_files(root)
    if not files:
        print("holder wording: nothing named to read (zero is not clean)")
        return 2
    problems, unread = check(files)
    print(json.dumps({"files": len(files), "problems": problems, "unread": unread}, indent=2))
    return 2 if unread else 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
