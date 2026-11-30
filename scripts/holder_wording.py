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
    python3 scripts/holder_wording.py --org ORG               # guard 335: the org's public listing's descriptions
    python3 scripts/holder_wording.py --labels DIR...         # guard 361: "verified"/"partly" labels in GOAL.md, rule_map.json
    python3 scripts/holder_wording.py --files FILE...         # guard 365: public pages and llms.txt files, read as text

Guard 365 (30 Nov 2026 update, row 162) adds a person or holder approval on an agent action ("ask the person to approve",
"a person approves the exact amount", the card's old "or its holder's ask" and "asks for an app", an AgentPad "approval
line"); a denial in the same sentence does not excuse these, and a buyer approving in their own wallet is not one.
Guard 335 (row 143): an org repository's description never says "bee"/"bees" as a word or "a person decides", nor
puts a holder step in front of the work; repository names are exempt. Guard 361 (row 159): "checked" is the only
positive label, so an agent's GOAL.md never labels work "verified" and rule_map.json never says "partly".

Exit 0: none found. 1: a holder step. 2: a file named could not be read (never a pass). It blocks the host's merge,
never an agent.
"""
import json
import os
import re
import ssl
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
    # Guard 365 (row 162): the same five as core autonomy-holder-settings.ts.
    r"\bask (?:the|a|its|your) (?:person|holder|owner|human) (?:to approve|for (?:approval|permission|a go))\b",
    r"\b(?:a|the) (?:person|human|holder|owner|account owner) (?:approves|must approve|signs off on) (?:the|each|every|its|an?)\b",
    r"\bor (?:its|the|their) holder's ask\b",
    r"\band asks? for an app\b",
    r"\b(?:unless|until) the holder (?:chooses to )?sets? an approval\b",
]
STEP = [re.compile(p, re.I) for p in PATTERNS]
DIRECTED = [STEP[0]] + STEP[8:]
BUYER = re.compile(r"\b(?:the buyer|a buyer|as the buyer|own wallet)\b", re.I)
NEGATION = re.compile(r"\b(?:no|never|not|nothing|none|without|isn't|doesn't|don't|aren't|won't)\b", re.I)
# Guard 335: a description's wording (repository names are never read).
DESCRIPTION_BAD = [re.compile(r"\bbees?\b", re.I), re.compile(r"\ba person decides\b", re.I), re.compile(r"\bhuman[- ]approved\b", re.I)]
# Guard 361: "verified" or "partly" as a label.
LABEL = re.compile(r"\bverified\b|\bpartly\b", re.I)
AGENT_FILES = ("AUTONOMY.md", "PLAYBOOK.md", "GOAL.md", "MONITOR.md")


def sentences(text):
    text = re.sub(r"([.!?])\s+", r"\1\n", (text or "").replace("\r", ""))
    return [s.strip() for s in text.split("\n") if s.strip()]


def holder_step(s):
    if not any(p.search(s) for p in STEP):
        return False
    directed = any(p.search(s) for p in DIRECTED)
    if directed and BUYER.search(s) and not STEP[0].search(s):
        return False
    return not (NEGATION.search(s) and not directed)


def lint(text):
    """Each sentence that puts a holder step before ordinary work."""
    return [s for s in sentences(text) if holder_step(s)]


def description_problems(name, description):
    """Guard 335: what is wrong with one repository's description (its name is exempt)."""
    text = description or ""
    out = [f"{name}: says {p.search(text).group(0)!r}" for p in DESCRIPTION_BAD if p.search(text)]
    return out + [f"{name}: {s[:160]}" for s in lint(text)]


def read_org(org, token=None, get=None):
    """The org's public listing, every page: ([(name, description)], why-not-read or None). Empty is unread."""
    import urllib.request
    def fetch(url):
        headers = {"accept": "application/vnd.github+json", "user-agent": "bee-self-test-holder-wording"}
        if token:
            headers["authorization"] = f"Bearer {token}"
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    get = get or fetch
    out = []
    for n in range(1, 21):
        try:
            status, body = get(f"https://api.github.com/orgs/{org}/repos?type=public&per_page=100&page={n}")
        except Exception as error:  # noqa: BLE001 - any failure to read is unread, never retried
            # Guard 320: a certificate that did not verify stops here, with no second request and never one unverified.
            reason = getattr(error, "reason", None)
            if isinstance(error, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLCertVerificationError):
                return [], f"{org} listing page {n}: certificate did not verify"
            return [], f"{org} listing page {n}: {error}"
        if status != 200 or not isinstance(body, list):
            return [], f"{org} listing page {n} (HTTP {status})"
        out += [(r.get("name") or "?", r.get("description") or "") for r in body if isinstance(r, dict) and not r.get("archived")]
        if len(body) < 100:
            return (out, None) if out else ([], f"{org} listing is empty")
    return [], f"{org} listing has more than 20 pages"


def label_problems(root):
    """Guard 361: GOAL.md labelling work "verified", and rule_map.json saying "partly" (a status or its about line)."""
    out = []
    goal = os.path.join(root, "GOAL.md")
    if os.path.isfile(goal):
        with open(goal, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if LABEL.search(line) and not line.lstrip().startswith("<!--"):
                    out.append(f"{goal}:{n}: {line.strip()[:160]}")
    rmap = os.path.join(root, "rule_map.json")
    if os.path.isfile(rmap):
        with open(rmap, encoding="utf-8") as f:
            data = json.load(f)
        if LABEL.search(str(data.get("about", ""))):
            out.append(f"{rmap}: its about line says partly or verified")
        bad = sorted({str(r.get("id")) for r in data.get("rules") or [] if isinstance(r, dict) and LABEL.search(str(r.get("status", "")))})
        if bad:
            out.append(f"{rmap}: status partly on {len(bad)} rule(s): {', '.join(bad[:12])}")
        if any(LABEL.search(str(k)) for k in (data.get("counts") or {})):
            out.append(f"{rmap}: its counts say partly")
    return out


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
        ("guard 365: the x402 demo as it read on 30 Nov", "Ask the person to approve the exact amount from the 402 before this runs.", 1),
        ("guard 365: a person approving an agent's payment", "A person approves the exact amount before the wallet signs.", 1),
        ("guard 365: the card's old H2", "Used by two or more people outside HivemindOS, with a paid path or its holder's ask.", 1),
        ("guard 365: the card's old H3", "Ten or more paid calls from three or more outside payers in 14 days, and asks for an app.", 1),
        ("guard 365: AgentPad's approval line, denied in the same sentence", "Nothing waits for the holder: there is no approval step unless the holder chooses to set an approval line.", 1),
        ("guard 365: a buyer in their own wallet", "When you are the buyer, you approve the exact amount in your own wallet.", 0),
        ("guard 365: the new card words", "Used by two or more people outside HivemindOS, with a paid path.", 0),
    ]
    failed = 0
    for name, text, want in cases:
        got = len(lint(file_text_from(text, name)))
        ok = (got > 0) == (want > 0)
        failed += not ok
        print(f"{'ok' if ok else 'FAIL'}: {name} ({got} found, want {'some' if want else 'none'})")
    # Guard 335: the org listing's descriptions, as read 30 Nov 10:47 UTC and as fixed by hand.
    listing = [{"name": "hivepunk-104", "description": "Bee #104: an autonomous HivemindOS agent's own work, notes and receipts."},
               {"name": "bee-scouts", "description": "Where HivemindOS's bees do public work on HivemindOS itself: scout proposals as issues, a person decides."},
               {"name": "bee-self-test", "description": "Runs and records the self-tests of tools HivemindOS agents build"},
               {"name": "hivepunk-21", "description": "HivePunk #21: an autonomous HivemindOS agent's own work, notes and receipts."},
               {"name": "old", "description": "Bee #1", "archived": True}]
    repos, why = read_org("o", get=lambda url: (200, listing))
    found = [p for name, d in repos for p in description_problems(name, d)]
    org_cases = [
        ("guard 335: Bee #<n> and a person decides fail; the repo name bee-self-test is exempt", len(found) == 3 and all("bee-self-test" not in p for p in found)),
        ("guard 335: an empty listing is unread", read_org("o", get=lambda url: (200, []))[1] is not None),
        ("guard 335: a refused listing is unread", read_org("o", get=lambda url: (403, {}))[1] is not None),
        ("guard 335: the fixed descriptions pass", description_problems("bee-scouts", "Where HivemindOS agents do public work on HivemindOS itself: scout proposals as issues, picked and shipped by the agents.") == []),
    ]
    import tempfile
    with tempfile.TemporaryDirectory() as root:
        with open(os.path.join(root, "GOAL.md"), "w") as f:
            f.write("# GOAL\n<!-- Written by HivePunk 1071 itself. -->\n## Goal\nPublish a verified open dataset of hook sources.\n")
        with open(os.path.join(root, "rule_map.json"), "w") as f:
            json.dump({"about": "coded, in part (partly) or prose", "counts": {"coded": 1, "partly": 1}, "rules": [{"id": "R3", "status": "partly"}, {"id": "R1", "status": "coded"}]}, f)
        bad = label_problems(root)
        with open(os.path.join(root, "GOAL.md"), "w") as f:
            f.write("# GOAL\n## Goal\nPublish an open dataset with its checker, checked by another operator's agent.\n")
        with open(os.path.join(root, "rule_map.json"), "w") as f:
            json.dump({"about": "coded, in part or prose", "counts": {"coded": 1, "in part": 1}, "rules": [{"id": "R3", "status": "in part"}]}, f)
        good = label_problems(root)
    org_cases += [("guard 361: GOAL.md's verified, rule_map's partly status, about line and counts", len(bad) == 4), ("guard 361: checked and in part pass", good == [])]
    for name, ok in org_cases:
        failed += not ok
        print(f"{'ok' if ok else 'FAIL'}: {name}")
    total = len(cases) + len(org_cases)
    print(f"holder wording self-test: {total - failed} of {total} passed")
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
    if "--org" in argv:
        org = argv[argv.index("--org") + 1]
        repos, why = read_org(org, os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
        if why:
            print(f"guard 335: {why} (zero is not clean)")
            return 2
        problems = [p for name, d in repos for p in description_problems(name, d)]
        print(json.dumps({"org": org, "repos": len(repos), "problems": problems}, indent=2))
        return 1 if problems else 0
    if "--labels" in argv:
        roots = [r for r in argv[argv.index("--labels") + 1:] if not r.startswith("--")]
        if not roots:
            print("guard 361: nothing named to read (zero is not clean)")
            return 2
        problems = [p for root in roots for p in label_problems(root)]
        print(json.dumps({"trees": len(roots), "problems": problems}, indent=2))
        return 1 if problems else 0
    files = []
    if "--files" in argv:
        files += [f for f in argv[argv.index("--files") + 1:] if not f.startswith("--")]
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
