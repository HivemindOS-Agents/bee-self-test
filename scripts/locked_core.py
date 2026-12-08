#!/usr/bin/env python3
"""Every item of an agent's locked core is somewhere a reader can open (B-64b, 8 Dec 2026 dev update, section 2).

The card's locked-core panel (each agent's /log, `core.locked`) lists what HivemindOS sets and the agent cannot change.
Some of it is not in the agent's repository: its spend cap is on chain and read through its own spend readout, its lift
tasks and held-out tests are this repository's lift/, its checks this repository's .github/workflows/. Those entries
carry `where` (shown as "kept by HivemindOS: <where>") and `url`. This check, for each agent:

  - an entry with no file in the repository (no sha, no files) and no url fails: the card would say only "not in its
    repository";
  - every url answers 200;
  - SPEND_CAP.md's url is that agent's own /agents/<n>/spend-readout.json, which names the agent and carries the daily
    limit and today's remainder the card shows (core agentSelfChangeSpendLine: "$X.XX a day, $Y.YY left today, ...");
  - the agent's repository holds no SPEND_CAP.md, lift/ or evals/ at its root: nothing of the host's is copied there.

    python3 scripts/locked_core.py --self-test     # fixtures, no network
    python3 scripts/locked_core.py DIR...          # clones of hivepunk-<n>; the card's /log and urls read live

Until the agents service release that adds `where` and `url`, the host-kept entries read "no url": report-only in
shadow.json until its decide-by date. Exit 0 when nothing is wrong, 1 when something is, 2 when something could not be
read.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
AGENTS_API = "https://agents.hivemindos.app"
LOG_URL = AGENTS_API + "/agents/{n}/log"
READOUT_URL = AGENTS_API + "/agents/{n}/spend-readout.json"
NOT_AT_ROOT = ("SPEND_CAP.md", "lift", "evals")
MICRO = re.compile(r"^[0-9]{1,30}$")


class Unread(Exception):
    pass


def spend_line(readout, now):
    """core agentSelfChangeSpendLine: (state, text) as the card shows it."""
    r = readout if isinstance(readout, dict) else None
    policy = r.get("policyOf") if r and isinstance(r.get("policyOf"), dict) else None
    micro = lambda x: int(x) / 1e6 if isinstance(x, str) and MICRO.match(x) else None  # noqa: E731
    limit, left = micro((policy or {}).get("dailyLimitMicroUsdc")), micro((policy or {}).get("remainingTodayMicroUsdc"))
    if r is None or limit is None or left is None:
        return "none", "no readout"
    try:
        stale = datetime.datetime.fromisoformat(str(r.get("staleAfterUtc")).replace("Z", "+00:00"))
    except ValueError:
        return "stale", "readout stale"
    if now > stale:
        return "stale", "readout stale"
    stopped = "stopped" if r.get("isStopped") is True else "not stopped" if r.get("isStopped") is False else "stopped or not unread"
    return "read", f"${limit:.2f} a day, ${left:.2f} left today, {stopped}"


def entry_problems(agent, core, status_of, readout_of):
    """The problems of one agent's `core` view. status_of(url) is the HTTP status; readout_of(url) the readout JSON."""
    if not isinstance(core, dict) or not isinstance(core.get("locked"), list):
        return ["its /log has no core.locked list"]
    out = []
    for e in core["locked"]:
        if not isinstance(e, dict) or not isinstance(e.get("path"), str):
            out.append("an entry with no path")
            continue
        path, url = e["path"], e.get("url")
        there = bool(e.get("sha")) or (isinstance(e.get("files"), int) and e["files"] > 0)
        if not there and not url:
            out.append(f"{path}: no file in its repository and no url")
            continue
        if url and not (isinstance(url, str) and url.startswith("https://")):
            out.append(f"{path}: its url is not an https address")
            continue
        if url and not there and not e.get("where"):
            out.append(f"{path}: a url with no `where` to show")
        if url:
            status = status_of(url)
            if status != 200:
                out.append(f"{path}: {url} answers {status}")
        if path == "SPEND_CAP.md" and url:
            own = READOUT_URL.format(n=agent)
            if url != own:
                out.append(f"SPEND_CAP.md: its url is {url}, not this agent's own readout {own}")
                continue
            readout = readout_of(url)
            if not isinstance(readout, dict) or str(readout.get("agent")) != agent:
                out.append(f"SPEND_CAP.md: the readout does not name agent {agent}")
                continue
            state, text = spend_line(readout, datetime.datetime.now(datetime.timezone.utc))
            if state == "none":
                out.append("SPEND_CAP.md: the readout carries no daily limit and remainder for the card to show")
    return out


def root_problems(names):
    return [f"{n}{'/' if n != 'SPEND_CAP.md' else ''} is at its repository's root: HivemindOS keeps it, never in an agent's repository" for n in NOT_AT_ROOT if n in names]


def http_status(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET", headers={"user-agent": "bee-self-test"}), timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as error:
        return error.code
    except Exception as error:  # noqa: BLE001
        return f"no answer ({error.__class__.__name__})"


def fetch_json(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"user-agent": "bee-self-test"}), timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as error:  # noqa: BLE001
        raise Unread(f"{url} could not be read ({error.__class__.__name__})")


def root_names(repo):
    r = subprocess.run(["git", "-C", repo, "ls-tree", "--name-only", "HEAD"], capture_output=True)
    if r.returncode != 0:
        raise Unread(f"{repo}: its tree could not be read")
    return set(r.stdout.decode().split("\n")) - {""}


def live(dirs):
    statuses, bad = {}, 0
    status_of = lambda url: statuses.setdefault(url, http_status(url))  # noqa: E731
    for repo in dirs:
        agent = os.path.basename(os.path.normpath(repo)).removeprefix("hivepunk-")
        log = fetch_json(LOG_URL.format(n=agent))
        problems = entry_problems(agent, log.get("core") if isinstance(log, dict) else None, status_of, fetch_json) + root_problems(root_names(repo))
        print(f"{agent}: {'ok' if not problems else '; '.join(problems)}")
        bad += bool(problems)
    print(f"{bad} of {len(dirs)} agents' locked cores fail")
    return 1 if bad else 0


def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    now = datetime.datetime(2026, 12, 8, 13, 0, tzinfo=datetime.timezone.utc)
    readout = {"agent": "547", "staleAfterUtc": "2026-12-08T13:03:24.000Z", "isStopped": False,
               "policyOf": {"dailyLimitMicroUsdc": "5000000", "remainingTodayMicroUsdc": "4250000"}}
    want("the card's spend line", spend_line(readout, now) == ("read", "$5.00 a day, $4.25 left today, not stopped"), spend_line(readout, now))
    want("a stale readout", spend_line(readout, now + datetime.timedelta(minutes=10))[1] == "readout stale")
    want("no readout", spend_line(None, now) == ("none", "no readout") and spend_line({"policyOf": {}}, now)[0] == "none")
    want("stopped", spend_line({**readout, "isStopped": True}, now)[1].endswith(", stopped"))

    gh = "https://github.com/HivemindOS-Agents/bee-self-test/tree/main/"
    good = {"locked": [
        {"path": "IDENTITY.md", "sha": "a" * 40, "files": 1},
        {"path": "watchdog/", "sha": None, "files": 23},
        {"path": "SPEND_CAP.md", "sha": None, "files": 0, "where": "on chain, its spend-readout.json", "url": READOUT_URL.format(n="547")},
        {"path": "lift/", "sha": None, "files": 0, "where": "bee-self-test/lift/", "url": gh + "lift"},
        {"path": ".github/workflows/", "sha": None, "files": 0, "where": "bee-self-test/.github/workflows/", "url": gh + ".github/workflows"},
    ]}
    ok = lambda url: 200  # noqa: E731
    reads = lambda url: readout  # noqa: E731
    want("the released view passes", entry_problems("547", good, ok, reads) == [], entry_problems("547", good, ok, reads))
    today = {"locked": [{"path": "SPEND_CAP.md", "sha": None, "files": 0}, {"path": "lift/", "sha": None, "files": 0}, {"path": "evals/", "sha": None, "files": 0}]}
    got = entry_problems("547", today, ok, reads)
    want("fixture: entries with no file and no url (today's /log)", got == ["SPEND_CAP.md: no file in its repository and no url", "lift/: no file in its repository and no url", "evals/: no file in its repository and no url"], got)
    got = entry_problems("547", good, lambda url: 404 if url.endswith("lift") else 200, reads)
    want("fixture: a link that does not answer 200", got == [f"lift/: {gh}lift answers 404"], got)
    other = {"locked": [{**good["locked"][2], "url": READOUT_URL.format(n="632")}]}
    want("fixture: another agent's readout", entry_problems("547", other, ok, reads)[0].startswith("SPEND_CAP.md: its url is"))
    want("fixture: a readout that names another agent", entry_problems("547", good, ok, lambda url: {**readout, "agent": "632"}) == ["SPEND_CAP.md: the readout does not name agent 547"])
    want("fixture: a readout with no figures for the card", entry_problems("547", good, ok, lambda url: {"agent": "547"}) == ["SPEND_CAP.md: the readout carries no daily limit and remainder for the card to show"])
    want("an http url is refused", entry_problems("547", {"locked": [{"path": "lift/", "files": 0, "where": "x", "url": "http://x"}]}, ok, reads) == ["lift/: its url is not an https address"])
    want("a url with nothing to show", entry_problems("547", {"locked": [{"path": "lift/", "files": 0, "url": gh + "lift"}]}, ok, reads) == ["lift/: a url with no `where` to show"])
    want("no core list", entry_problems("547", None, ok, reads) == ["its /log has no core.locked list"])
    want("fixture: SPEND_CAP.md, lift/ and evals/ at an agent's root", len(root_problems({"README.md", "SPEND_CAP.md", "lift", "evals", "workflows"})) == 3)
    want("an agent root without them", root_problems({"README.md", "IDENTITY.md", "IDENTITY.md.sig", "workflows", "logs"}) == [])
    print(f"{cases - len(bad)} of {cases} locked_core cases pass")
    for b in bad:
        print("FAIL " + b)
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    try:
        return live(argv)
    except Unread as error:
        print(f"STOP {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
