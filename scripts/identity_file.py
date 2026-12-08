#!/usr/bin/env python3
"""IDENTITY.md, the host-written and signed identity of every agent (B-64a, 8 Dec 2026 dev update, section 2).

HivemindOS writes IDENTITY.md at the root of each agent's repository from three inputs only (its hosted
registration.json, its NFT metadata and its repository's name) and signs it in IDENTITY.md.sig with the Evidence Lab
key (README, "Evidence Lab signing key"). The agent does not change it: its own writes refuse both paths. Lane F's
launch pair reads `roleWords` from it. The file's rules are HivemindOS core agent-identity-file.ts; this is their
second copy, and fixtures/identity/cases.json (made with core's own code) fails here, word for word, when the two
differ.

    python3 scripts/identity_file.py --self-test     # the fixtures only, no network
    python3 scripts/identity_file.py DIR...          # clones of hivepunk-<n> (with history): each one's IDENTITY.md
                                                     # on main, its signature, and its history since its coin locked

What a file must be, on main:
  - the seven lines `agent:`, `name:`, `persona:`, `roleWords:`, `lane:`, `personaSource:`, `writtenAt:` in the host's
    layout, nothing added, broken or moved; `agent` is the repository's agent;
  - persona and lane at most 80 characters, one line each, no link;
  - roleWords only words of the role-word table (served at ROLE_WORDS_URL), in table order, each once;
  - personaSource one of registration.json, nft-metadata, repo-name; writtenAt a UTC time;
  - IDENTITY.md.sig names the agent, the sha256 of the file's exact bytes and a key id that is the README's current or
    a listed previous Lab key, and its signature verifies under that key ("hiveos-host-sig-v1\\nidentity\\n<agent>\\n<sha>");
  - after its coin's identity record locked (`identity.lockedAt` at /agents/<n>/coin), the file never changes: every
    version committed since then has the sha256 the record froze (`identity.identitySha`), or, for a coin locked before
    identity files ("missing" or no sha), the first file written after the lock and no other.

Until the agents service release that writes the files, every agent reads "no IDENTITY.md": report-only in
shadow.json until its decide-by date. Exit 0 when nothing is wrong, 1 when something is, 2 when something could not be
read.
"""
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import host_sig  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures", "identity", "cases.json")
AGENTS_API = "https://agents.hivemindos.app"
ROLE_WORDS_URL = AGENTS_API + "/agentpad/role-words.json"
COIN_URL = AGENTS_API + "/agents/{n}/coin"
FILE = "IDENTITY.md"
SIG_FILE = "IDENTITY.md.sig"
MOST = 80
KEYS = ("agent", "name", "persona", "roleWords", "lane", "personaSource", "writtenAt")
SOURCES = ("registration.json", "nft-metadata", "repo-name")
FOOTER = ("Written by HivemindOS from this agent's registration.json, its NFT metadata and its repository name, and signed "
          "in IDENTITY.md.sig with the Evidence Lab key. The agent does not change this file; what it adds itself is in "
          "PLAYBOOK.md and its skills.")
# core AGENT_IDENTITY_LINK, and a markdown link's "](".
LINK = re.compile(r"\b(?:https?|ftp)://\S*|\bwww\.\S*|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:app|com|io|xyz|org|net|ai|dev|eth|gg|so|co)(?:/\S*)?", re.I | re.A)
FIELD = re.compile(r"^([A-Za-z]+):[ \t]?(.*)$")
UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")


class Unread(Exception):
    pass


def has_link(text):
    return bool(LINK.search(text)) or "](" in text


def role_words_of(text, table):
    """core agentPadRoleWordsOf: the table's words in a text, in table order, each once."""
    words = set(re.findall(r"[a-z0-9]+", text.lower()))
    out = []
    for sector in table["sectors"]:
        for w in sector["words"]:
            if w in words and w not in out:
                out.append(w)
    return out


def read_file(text):
    """core readAgentIdentityFile."""
    if not isinstance(text, str):
        return None
    got = {}
    for line in text.split("\n"):
        m = FIELD.match(re.sub(r"\r$", "", line))
        if m and m.group(1) in KEYS and m.group(1) not in got:
            got[m.group(1)] = m.group(2).strip()
    if not got.get("agent"):
        return None
    return {
        "agent": got["agent"], "name": got.get("name", ""), "persona": got.get("persona", ""), "lane": got.get("lane", ""),
        "personaSource": got.get("personaSource") if got.get("personaSource") in SOURCES else "registration.json",
        "writtenAt": got.get("writtenAt", ""),
        "roleWords": [w.strip().lower() for w in got.get("roleWords", "").split(",") if w.strip()],
    }


def markdown(f):
    """core agentIdentityMarkdown: the host's layout."""
    return "\n".join(["# Identity", "", f"agent: {f['agent']}", f"name: {f['name']}", f"persona: {f['persona']}",
                      f"roleWords: {', '.join(f['roleWords'])}", f"lane: {f['lane']}", f"personaSource: {f['personaSource']}",
                      f"writtenAt: {f['writtenAt']}", "", FOOTER, ""])


def file_problems(text, table, agent=None):
    """core agentIdentityFileProblems, word for word."""
    if not isinstance(text, str):
        return ["no IDENTITY.md"]
    f = read_file(text)
    if not f:
        return ["no agent line"]
    out = []
    lines = text.split("\n")
    for key in KEYS:
        if not any(line.startswith(f"{key}:") for line in lines):
            out.append(f"no {key} line")
    if "\r" in text:
        out.append("a carriage return in the file")
    if agent is not None and f["agent"] != agent:
        out.append(f"agent reads {f['agent']}, not {agent}")
    for key in ("persona", "lane"):
        if not f[key]:
            out.append(f"{key} is empty")
        if len(f[key]) > MOST:
            out.append(f"{key} is {len(f[key])} characters, over {MOST}")
        if has_link(f[key]):
            out.append(f"{key} holds a link")
    want = role_words_of(" ".join(f["roleWords"]), table)
    if want != f["roleWords"]:
        out.append(f"roleWords {', '.join(f['roleWords'])} are not table words in table order, each once (the table reads {', '.join(want) or 'none'})")
    if not any(f"personaSource: {s}" in lines for s in SOURCES):
        out.append("personaSource is not registration.json, nft-metadata or repo-name")
    if not UTC.match(f["writtenAt"]):
        out.append("writtenAt is not a UTC time")
    if not out and markdown(f) != text:
        out.append("not in the host's layout (a line added, broken or moved)")
    return out


def read_sig(text):
    """core readAgentIdentitySig."""
    try:
        r = json.loads(text) if isinstance(text, str) else None
    except ValueError:
        return None
    if (not isinstance(r, dict) or r.get("v") != 1 or not isinstance(r.get("agent"), str) or not isinstance(r.get("sha256"), str)
            or not HEX64.match(r["sha256"]) or not isinstance(r.get("keyid"), str) or not HEX16.match(r["keyid"])
            or not isinstance(r.get("sig"), str) or not r["sig"]):
        return None
    return r


def sig_problem(sig_text, agent, sha256, keys):
    """core agentIdentitySigProblem, with the Lab keys {keyid: public key base64}: None when the host signed these bytes."""
    if sig_text is None:
        return "no IDENTITY.md.sig"
    s = read_sig(sig_text)
    if not s:
        return "IDENTITY.md.sig cannot be read"
    if s["keyid"] not in keys:
        return f"signed by key {s['keyid']}, which is not the Lab's current or a listed previous key"
    if s["agent"] != agent:
        return f"signed for agent {s['agent']}, not {agent}"
    if s["sha256"] != sha256.lower():
        return "signed over other bytes than this IDENTITY.md"
    text = host_sig.sig_text("identity", [agent, sha256.lower()])
    if not text or not host_sig.verify(keys[s["keyid"]], text, s["sig"]):
        return "its signature does not verify"
    return None


def sha_of(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


def freeze_problems(versions, record):
    """After lockedAt the file never changes. `versions` are the file's versions oldest first, as (commit, UTC time,
    sha256 or None when the commit removed it); `record` is the coin's identity record ({lockedAt: ms, identitySha})."""
    locked = record.get("lockedAt") if isinstance(record, dict) else None
    if not isinstance(locked, int) or isinstance(locked, bool):
        return []
    at = datetime.datetime.fromtimestamp(locked / 1000, datetime.timezone.utc)
    frozen = record.get("identitySha") if isinstance(record.get("identitySha"), str) and HEX64.match(record.get("identitySha")) else None
    out, first = [], None
    for commit, when, sha in versions:
        if when <= at:
            continue
        want = frozen or first
        if sha is None:
            out.append(f"{commit[:12]} removed IDENTITY.md after the coin locked")
        elif want is None:
            first = sha
        elif sha != want:
            out.append(f"{commit[:12]} changed IDENTITY.md after the coin locked ({sha[:12]}, frozen {want[:12]})")
    return out


def readme_keys(path=host_sig.README):
    """{keyid: public key} for the README's current Lab key and each key it lists as previous (a key change keeps old
    signatures readable: the old key id moves to "Previous Evidence Lab signing keys")."""
    keyid, public = host_sig.readme_key(path)
    keys = {keyid: public}
    text = open(path, encoding="utf-8").read()
    m = re.search(r"^Previous Evidence Lab signing keys: (.*)$", text, re.M)
    if not m:
        raise Unread("the README has no 'Previous Evidence Lab signing keys:' line (write 'none' when there are none)")
    for kid, pub in re.findall(r"key id `([0-9a-f]{16})`, Ed25519 public key `([A-Za-z0-9+/]{43}=)`", m.group(1)):
        if hashlib.sha256(pub.encode()).hexdigest()[:16] != kid:
            raise Unread(f"previous key {kid} is not the sha256 of its public key")
        keys[kid] = pub
    return keys


def fetch_json(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"user-agent": "bee-self-test"}), timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as error:  # noqa: BLE001 - any failure is "could not be read"
        raise Unread(f"{url} could not be read ({error.__class__.__name__})")


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    return r.returncode, r.stdout


def at_commit(repo, commit, path):
    code, out = git(repo, "show", f"{commit}:{path}")
    return out if code == 0 else None


def history(repo):
    code, out = git(repo, "log", "--reverse", "--format=%H %cI", "--", FILE)
    if code != 0:
        raise Unread(f"{repo}: its history could not be read")
    versions = []
    for line in out.decode().split("\n"):
        if line.strip():
            commit, when = line.split(" ", 1)
            data = at_commit(repo, commit, FILE)
            versions.append((commit, datetime.datetime.fromisoformat(when.strip()).astimezone(datetime.timezone.utc), sha_of(data) if data is not None else None))
    return versions


def check_repo(repo, table, keys, record):
    agent = os.path.basename(os.path.normpath(repo)).removeprefix("hivepunk-")
    data, sig = at_commit(repo, "HEAD", FILE), at_commit(repo, "HEAD", SIG_FILE)
    if data is None:
        return ["no IDENTITY.md"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ["IDENTITY.md is not UTF-8"]
    out = file_problems(text, table, agent)
    problem = sig_problem(sig.decode("utf-8", "replace") if sig is not None else None, agent, sha_of(data), keys)
    if problem:
        out.append(problem)
    out += freeze_problems(history(repo), record or {})
    return out


def role_word_table():
    table = fetch_json(ROLE_WORDS_URL)
    if not isinstance(table, dict) or not isinstance(table.get("sectors"), list):
        raise Unread("the role-word table could not be read")
    return table


def live(dirs):
    keys = readme_keys()
    # The table is read only when a file is there to judge: before the agents release that serves it, every agent
    # reads "no IDENTITY.md" (a finding, exit 1), not an unread input.
    have = [d for d in dirs if at_commit(d, "HEAD", FILE) is not None]
    table = role_word_table() if have else None
    bad = 0
    for repo in dirs:
        agent = os.path.basename(os.path.normpath(repo)).removeprefix("hivepunk-")
        coin = fetch_json(COIN_URL.format(n=agent))
        record = coin.get("identity") if isinstance(coin, dict) else None
        problems = check_repo(repo, table, keys, record)
        locked = "locked" if isinstance(record, dict) and record.get("lockedAt") else "not locked"
        print(f"{agent}: {'ok' if not problems else '; '.join(problems)} (coin identity {locked})")
        bad += bool(problems)
    print(f"{bad} of {len(dirs)} agents' IDENTITY.md fail")
    return 1 if bad else 0


def self_test():
    doc = json.load(open(FIXTURES, encoding="utf-8"))
    table = doc["roleWords"]
    keys = {doc["keys"]["current"]["keyid"]: doc["keys"]["current"]["public_key"]}
    keys.update({k["keyid"]: k["public_key"] for k in doc["keys"]["previous"]})
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    for k in [doc["keys"]["current"], doc["keys"]["stranger"], *doc["keys"]["previous"]]:
        want(f"key id {k['keyid']} is the sha256 of its key", hashlib.sha256(k["public_key"].encode()).hexdigest()[:16] == k["keyid"])
    for case in doc["files"]:
        got = file_problems(case["text"], table, case["agent"])
        want(f"{case['name']}: the file's problems are core's", got == case["problems"], got)
        got = sig_problem(case["sig"], case["agent"], sha_of(case["text"]), keys)
        want(f"{case['name']}: the signature's problem is core's", got == case["sigProblem"], got)
    by = {c["name"]: c for c in doc["files"]}
    blank, none, injected = read_file(by["blank description"]["text"]), read_file(by["no table word"]["text"]), read_file(by["injected"]["text"])
    want("blank description: the Archetype trait, no roleWords, general work",
         (blank["personaSource"], blank["roleWords"], blank["lane"]) == ("nft-metadata", [], "general work"), blank)
    want("no table word: no roleWords", none["roleWords"] == [], none)
    want("injected: only table words, nothing of the pair", injected["roleWords"] == ["research", "trading"] and not re.search(r"nvda|pair|evil", by["injected"]["text"], re.I), injected)
    want("the 547 file reads agent, research", read_file(by["good"]["text"])["roleWords"] == ["agent", "research"])
    want("another agent's repository", file_problems(by["good"]["text"], table, "632") == ["agent reads 547, not 632"])
    want("role words: table order, whole words, each once", role_words_of("Research agents AGENT trading-desk researcher", table) == ["agent", "agents", "research", "trading"])
    for text, ok in [("see https://x.example", True), ("www.spam.example", True), ("[a](b)", True), ("hivemindos.app/agents", True),
                     ("market research, wallet analysis", False), ("risk-aware strategy", False)]:
        want(f"link {text!r}", has_link(text) == ok)

    # After lockedAt the file never changes (fixtures: identity changed after lockedAt, agent edit after freeze).
    t = lambda s: datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))  # noqa: E731
    lock = int(t("2026-12-09T12:00:00Z").timestamp() * 1000)
    a, b = "a" * 64, "b" * 64
    before = [("c1" * 20, t("2026-12-08T22:00:00Z"), b), ("c2" * 20, t("2026-12-09T06:00:00Z"), a)]
    want("a file that changed before the lock is fine", freeze_problems(before, {"lockedAt": lock, "identitySha": a}) == [])
    edit = before + [("c3" * 20, t("2026-12-09T13:00:00Z"), b), ("c4" * 20, t("2026-12-09T13:05:00Z"), a)]
    got = freeze_problems(edit, {"lockedAt": lock, "identitySha": a})
    want("fixture: an agent edit after the freeze is named, the host's put-back is not", len(got) == 1 and got[0].startswith("c3c3") and "changed" in got[0], got)
    want("fixture: an identity changed after lockedAt, the record's sha the frozen one", freeze_problems(before[:1] + [("c5" * 20, t("2026-12-10T00:00:00Z"), b)], {"lockedAt": lock, "identitySha": b}) == [])
    gone = freeze_problems(before + [("c6" * 20, t("2026-12-10T00:00:00Z"), None)], {"lockedAt": lock, "identitySha": a})
    want("removed after the lock", len(gone) == 1 and "removed" in gone[0], gone)
    old = [("d1" * 20, t("2026-12-10T00:00:00Z"), a), ("d2" * 20, t("2026-12-11T00:00:00Z"), b)]
    got = freeze_problems(old, {"lockedAt": lock, "identitySha": "missing"})
    want("a coin locked before identity files: the first file after the lock, then no other", len(got) == 1 and got[0].startswith("d2d2"), got)
    want("not locked: anything goes", freeze_problems(edit, {"lockedAt": None, "identitySha": a}) == [] and freeze_problems(edit, {}) == [])

    # The README: the current key and the previous ones, each key id its key's sha256.
    import tempfile
    cur, prev = doc["keys"]["current"], doc["keys"]["previous"][0]
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "README.md")
        head = f"Evidence Lab signing key: key id `{cur['keyid']}`, Ed25519 public key `{cur['public_key']}`.\n"
        open(p, "w").write(head + "Previous Evidence Lab signing keys: none.\n")
        want("README: none previous", readme_keys(p) == {cur["keyid"]: cur["public_key"]})
        open(p, "w").write(head + f"Previous Evidence Lab signing keys: key id `{prev['keyid']}`, Ed25519 public key `{prev['public_key']}` (until 2027-01-01).\n")
        want("README: a key change lists the old key", readme_keys(p) == {cur["keyid"]: cur["public_key"], prev["keyid"]: prev["public_key"]})
        open(p, "w").write(head)
        try:
            readme_keys(p)
            want("README with no previous line refuses", False)
        except Unread:
            want("README with no previous line refuses", True)
    want("this README reads", HEX16.match(next(iter(readme_keys()))) is not None)

    # A repository end to end: a real git history, the host's file, then an agent's edit.
    with tempfile.TemporaryDirectory() as tmp:
        repo = os.path.join(tmp, "hivepunk-547")
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@x"}
        run = lambda *a, at=None: subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, env={**env, **({"GIT_COMMITTER_DATE": at, "GIT_AUTHOR_DATE": at} if at else {})})  # noqa: E731
        os.makedirs(repo)
        run("init", "-q")
        want("no file reads no IDENTITY.md", check_repo(repo, table, keys, None) == ["no IDENTITY.md"])
        open(os.path.join(repo, FILE), "w", newline="").write(by["good"]["text"])
        open(os.path.join(repo, SIG_FILE), "w", newline="").write(by["good"]["sig"])
        run("add", "-A")
        run("commit", "-qm", "host", at="2026-12-08T22:00:00Z")
        record = {"lockedAt": lock, "identitySha": sha_of(by["good"]["text"])}
        want("the host's file, signed, frozen", check_repo(repo, table, keys, record) == [], check_repo(repo, table, keys, record))
        open(os.path.join(repo, FILE), "w", newline="").write(by["agent edit"]["text"])
        run("commit", "-qam", "agent", at="2026-12-09T13:00:00Z")
        got = check_repo(repo, table, keys, record)
        want("fixture: an agent edit after the freeze fails on the signature and the freeze", "signed over other bytes than this IDENTITY.md" in got and any("after the coin locked" in g for g in got), got)

    print(f"{cases - len(bad)} of {cases} identity_file cases pass")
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
    except (Unread, host_sig.Unread) as error:  # could not be read: never a pass
        print(f"STOP {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
