#!/usr/bin/env python3
"""The HiveOS Evidence Lab's weekly outside batch: +10 entries every 7 days, never past the criteria (dev update
2026-11-27 row 134, guard 298; the screen fixed for dev update 2026-12-02d row 208, HB-149, guard 440). Day 1 was
Thursday 27 Nov 2026 (batch 0, the nine seed entries); each Wednesday (Days 7, 14, 21, 28 ...) adds batch n+1.

Read-only, keyless sources (each one that does not answer is recorded "not read"; the batch stops only when none do):
  - MCP Registry   https://registry.modelcontextprotocol.io/v0/servers?search=x402  (repository.url)
  - Agentic.Market https://api.agentic.market/v1/services                             (any github.com link in a record)
  - Autonomo       https://autonomo.fun/api/v1/projects                               (any github.com link in a record)
  - Bazaar         https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources (any github.com link in a record)
  - GitHub topics  GitHub's repository search: topic:x402, topic:erc-8004, topic:mcp-server x402, topic:agent x402
                   (one page of 50 each)
  - GitHub code    GitHub's code search for x402 and ERC-8004 markers in package.json and pyproject.toml (one page of
                   50 each; GitHub answers code search only with a token, so without one it is "not read")
  - Curated lists  the README of each list in AWESOME_LISTS (xpaysh/awesome-x402, sudeepb02/awesome-erc8004) at its
                   default branch, one read each (row 208's awesome-list lane, 5 Dec): a line that names Base is read
                   as a catalog record, and every GitHub repository it links is a candidate (the list itself is not).
                   A line that does not name Base adds nothing: criterion 1 is read at the list line, as at a
                   catalog's record, which keeps the pool to what three batches can screen (guard 440).
  - ERC-8004 registrations (not built): the Base registry's Registered events and each agent's registration file.
                   Missing: a keyless Base RPC with eth_getLogs over the registry's whole range and its read line in
                   CALLS_PER_BATCH, and a decision on the registration files: an https one is served by the
                   registrant's own host, which the Lab does not read (only data: and ipfs:// files would be).
  - x402scan is never read: its reads are paid, and nothing here pays.
Each candidate repository is then read on GitHub's public API (repository, default branch head, git tree, package.json
at that commit, and the licence file when GitHub's own licence field is not a plain SPDX id) and must pass every
selection criterion of §70.6:
  1. Base: the catalog record names Base (its CAIP-2 id from scripts/chains.py, or "base"), or the repository's
     description or topics do.
  2. Found in a public catalog (every candidate comes from one).
  3. An open licence: an OSI licence in GitHub's licence field, or, when GitHub says NOASSERTION or nothing, in the
     LICENSE / LICENCE / COPYING file at the pinned commit. Source-available terms (Business Source License, SSPL,
     Elastic License, Commons Clause, PolyForm, Functional Source License) are refused as "licence: not open".
  4. A real self-test: test files in the tree and a test command scripts/outside_detect.py can pick.
  5. A commit in the last 60 days on the default branch.
  6. No .exe, .dll, .so or .dylib anywhere in the tree (rule 24).
  7. Not run, funded or paid by HiveOS: the owner is not HivemindOS-Agents or LiamVisionary, and no address in the
     catalog record is a Hive wallet (outside/hive-wallets.json).
  8. Not token-promo only: a name, description and topics led by the PROMO words below are refused.
A fork is screened as its upstream: the fork is refused ("fork") and the upstream joins the same run's candidates.

Never re-added: a repository already in seed.json, or one withdrawn at its operator's request (outside/withdrawn.json)
or by the Lab's own decision (outside/lab_withdrawn.json, row 208), by hash: it comes back only through a new claim.
At most 10 a batch and at most 1 per owner a batch; fewer pass, fewer are added. Each new entry is pinned to its
default branch's head commit, with "added" (the day) and "batch".

What the screen remembers (row 208):
  - outside/refused.json: every refused repository with its reason and day; it is skipped for REFUSED_DAYS (14) days,
    so last week's refusals never use this week's reads again. A rate limit or a read error is never a refusal and is
    never kept there: the repository is simply not screened yet.
  - outside/candidates.json: every candidate the catalogs name, with the batch it was first seen in and the batch it
    was last screened in. Candidates are screened oldest-waiting first, then in an order that is a hash of the
    repository and the batch's day (never by name, so the end of the alphabet is never starved).
  - The reads are counted per host and stop before CALLS_PER_BATCH (the published line); there is no other cap on
    how many candidates a run screens.

One line per run goes to outside/batches.jsonl: {at, batch, added, considered, passed_not_added, held_by_owner_cap,
refused: {reason: count}, sources: {name: read|not read}, repos_by_source: {name: n}, calls: {host: n}}. The listed
entries are re-screened with the same function on each run, as their own line {kind: "rescreen", at, entries: {repo:
ok|reason}, calls}; a listed entry is never removed by this script.

  outside_batch.py run [--out-new FILE] [--force]   re-screens the listed entries, then screens the catalogs; writes
                                                    seed.json, refused.json, candidates.json and batches.jsonl in the
                                                    current directory; FILE gets the new repositories, one a line
  outside_batch.py rescreen                         the listed entries only, one line to batches.jsonl
  outside_batch.py --check                          guard 440: fails when one owner holds over 20% of the listed
                                                    entries, a candidate has waited unscreened for 3 batches, or a
                                                    run's reads of one host passed the published line
  outside_batch.py --self-test                      fixtures/outside-batch/responses.json stands in for every read
(GITHUB_TOKEN is used for GitHub's read limits and code search when set.)

Runs no outside code."""
import datetime, hashlib, json, os, pathlib, re, sys, urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chains  # noqa: E402
import outside_detect  # noqa: E402
import outside_record  # noqa: E402

MOST = 10
OWNER_MOST = 1
OWNER_SHARE_MOST = 0.20
FRESH_DAYS = 60
REFUSED_DAYS = 14
UNSCREENED_BATCHES_MOST = 3
GH = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
# The published line (the Lab's rule r9 says it): one run reads at most this many times from one host. GitHub's API is
# the big one: about 3 reads a candidate (repository, head commit, tree) and 3 a listed entry's re-screen, plus the
# searches; 600 screens about 170 candidates a week, which clears the whole pool well inside 3 batches, and stays far
# under the workflow token's 1,000 reads an hour. raw.githubusercontent.com carries the package.json and licence files
# (one to three a candidate). A catalog is read once, the MCP Registry by up to 10 pages.
CALLS_PER_BATCH = {"api.github.com": 600, "raw.githubusercontent.com": 600}
CALLS_PER_CATALOG = 12
# A candidate costs at most this many reads of each host; screening stops when the next one might not fit.
CALLS_PER_CANDIDATE = {"api.github.com": 4, "raw.githubusercontent.com": 6}
SOURCES = {
    "mcp-registry": "https://registry.modelcontextprotocol.io/v0/servers?search=x402&limit=100",
    "agentic-market": "https://api.agentic.market/v1/services?limit=200",
    "autonomo": "https://autonomo.fun/api/v1/projects?limit=200",
    "bazaar": "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources?limit=200",
}
TOPIC_QUERIES = ("topic:x402", "topic:erc-8004", "topic:mcp-server x402", "topic:agent x402")
CODE_QUERIES = ('"x402" filename:package.json', '"x402" filename:pyproject.toml', '"erc-8004" filename:package.json', '"ERC-8004" filename:README.md')
NOT_READ = {"x402scan": "not read: its reads are paid"}
AWESOME_LISTS = ("xpaysh/awesome-x402", "sudeepb02/awesome-erc8004")
GITHUB_LINK = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?=[/#?\s\"'<>)\]]|$)")
BASE = re.compile(re.escape(chains.caip2(chains.BASE)) + r"\b|\bbase\b", re.I)
# Criterion 8's words, reviewed 2 Dec 2026 (row 208): the first seven, plus the plain promotion words seen in token
# launches. Not "sniper", "trading", "bot" or "token": those name what a tool does, not a promotion.
PROMO = re.compile(r"\b(pump(?:\.fun|fun)?|airdrops?|memecoins?|presales?|moon(?:shot)?|to the moon|1000x|100x|degens?|rug ?pulls?|"
                   r"giveaways?|shill(?:ing)?|ape in|lambo|guaranteed (?:returns?|profits?)|get rich)\b", re.I)
BINARY = re.compile(r"\.(exe|dll|so|dylib)$", re.I)
TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec)/|(\.|_)(test|spec)\.[cm]?[jt]sx?$|(^|/)test_[^/]+\.py$|_test\.(py|go)$")
WALLET = re.compile(r"0x[0-9a-fA-F]{40}")
LICENCE_FILE = re.compile(r"^(?:LICEN[CS]E|COPYING)(?:[.-][A-Za-z0-9.-]*)?$", re.I)
OPEN_SPDX = {"0bsd", "afl-3.0", "agpl-3.0", "apache-2.0", "artistic-2.0", "bsd-2-clause", "bsd-3-clause", "bsd-3-clause-clear", "bsl-1.0",
             "cc0-1.0", "ecl-2.0", "epl-1.0", "epl-2.0", "eupl-1.2", "gpl-2.0", "gpl-3.0", "isc", "lgpl-2.1", "lgpl-3.0", "mit", "mit-0",
             "mpl-2.0", "ms-pl", "ncsa", "osl-3.0", "postgresql", "unlicense", "upl-1.0", "zlib"}
NOT_OPEN_SPDX = {"busl-1.1", "sspl-1.0", "elastic-2.0", "polyform-noncommercial-1.0.0", "polyform-shield-1.0.0", "fsl-1.1-mit", "fsl-1.1-apache-2.0"}
# Licence texts, read from the file itself. Source-available first: a BSL file often quotes "Apache License" as its
# change licence, and must still be refused.
NOT_OPEN_TEXT = re.compile(r"Business Source License|\bBUSL\b|Server Side Public License|Elastic License|Commons Clause|PolyForm|Functional Source License", re.I)
OPEN_TEXT = (
    re.compile(r"Permission is hereby granted, free of charge, to any person obtaining a copy", re.I),  # MIT
    re.compile(r"Apache License,?\s+Version 2\.0", re.I),
    re.compile(r"Redistribution and use in source and binary forms, with or without\s+modification, are permitted", re.I),  # BSD
    re.compile(r"GNU (?:AFFERO |LESSER |LIBRARY )?GENERAL PUBLIC LICENSE", re.I),
    re.compile(r"Mozilla Public License,? (?:Version|v\.?) ?2\.0", re.I),
    re.compile(r"Permission to use, copy, modify, and(?:/or)? distribute this software for any", re.I),  # ISC, 0BSD
    re.compile(r"This is free and unencumbered software released into the public domain", re.I),  # Unlicense
    re.compile(r"Boost Software License", re.I),
    re.compile(r"CC0 1\.0 Universal", re.I),
)
NOT_READABLE = ("not readable: 404", "not readable: private", "not readable: archived", "not readable: read error")
CRITERIA = ("base", "licence", "licence: not open", "self-test", "recent commit", "native binaries", "hive-run", "token promo", "fork") + NOT_READABLE
# Reasons that are about this read, not about the repository: never kept in refused.json.
TRANSIENT = {"not readable: read error"}


class RateLimited(Exception):
    """GitHub said its read limit is spent: stop screening for this run, and count nothing as refused."""


class Reader:
    """GET with a timeout; returns (status, body text). Counts every read by host. A fixture map replaces the network in
    --self-test (a fixture may carry "headers")."""

    def __init__(self, fixtures=None, token=None):
        self.fixtures, self.token = fixtures, token
        self.calls = {}
        self.headers = {}

    def get(self, url):
        host = urllib.parse.urlsplit(url).hostname or "?"
        self.calls[host] = self.calls.get(host, 0) + 1
        if self.fixtures is not None:
            hit = self.fixtures.get(url)
            self.headers = {k.lower(): str(v) for k, v in ((hit or {}).get("headers") or {}).items()}
            return (404, "") if hit is None else (hit.get("status", 200), hit["body"] if isinstance(hit["body"], str) else json.dumps(hit["body"]))
        headers = {"user-agent": "bee-self-test-outside-batch", "accept": "application/json"}
        if self.token and url.startswith(GH):
            headers["authorization"] = f"Bearer {self.token}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as answer:
                self.headers = {k.lower(): v for k, v in answer.headers.items()}
                return answer.status, answer.read(5_000_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            self.headers = {k.lower(): v for k, v in (error.headers or {}).items()}
            try:
                body = error.read(20_000).decode("utf-8", "replace")
            except Exception:
                body = ""
            return error.code, body
        except Exception:
            self.headers = {}
            return 0, ""

    def json(self, url):
        status, body = self.get(url)
        if status != 200:
            return None
        try:
            return json.loads(body)
        except ValueError:
            return None

    def room(self):
        """Whether one more candidate's reads fit under the published line."""
        return all(self.calls.get(h, 0) + n <= CALLS_PER_BATCH[h] for h, n in CALLS_PER_CANDIDATE.items())


def rate_limited(status, body, headers):
    return status in (403, 429) and (headers.get("x-ratelimit-remaining") == "0" or "rate limit" in (body or "").lower() or "retry-after" in headers)


def gh_read(reader, url):
    """A GitHub API read: (status, json or None). Raises RateLimited when GitHub says the limit is spent."""
    status, body = reader.get(url)
    if rate_limited(status, body, reader.headers):
        raise RateLimited(url)
    if status != 200:
        return status, None
    try:
        return status, json.loads(body)
    except ValueError:
        return 0, None


def _add(found, owner, repo, source, text="", title="", wallets=()):
    if repo.lower() in ("orgs", "sponsors", "features", "about"):
        return
    key = f"{owner}/{repo}"
    hit = next((v for k, v in found.items() if k.lower() == key.lower()), None) or found.setdefault(key, {"sources": [], "text": "", "wallets": set(), "title": ""})
    if source not in hit["sources"]:
        hit["sources"].append(source)
    hit["text"] += " " + text
    hit["title"] = hit["title"] or title[:80]
    hit["wallets"].update(w.lower() for w in wallets)


def candidates(reader):
    """{repo: {"sources": [...], "text": catalog words, "wallets": {...}}}, {source: read|not read} and {source: n}."""
    found, seen, counts = {}, dict(NOT_READ), {}
    for name, url in SOURCES.items():
        data = reader.json(url)
        if data is None:
            seen[name] = "not read"
            continue
        seen[name] = "read"
        if name == "mcp-registry":
            records, page = [], data
            for _ in range(10):  # its pages, by cursor, up to 1,000 servers
                records += [(x.get("server") or {}) for x in (page or {}).get("servers", []) if isinstance(x, dict)]
                cursor = ((page or {}).get("metadata") or {}).get("nextCursor")
                if not cursor:
                    break
                page = reader.json(f"{url}&cursor={urllib.parse.quote(str(cursor), safe='')}")
        elif isinstance(data, dict):
            records = next((v for k, v in data.items() if k in ("services", "data", "items", "projects") and isinstance(v, list)), [])
        else:
            records = data if isinstance(data, list) else []
        mine = set()
        for rec in records:
            text = json.dumps(rec)
            words = " ".join(str(rec.get(k) or "") for k in ("name", "title", "description", "networks")) if isinstance(rec, dict) else ""
            title = str(rec.get("title") or rec.get("name") or "") if isinstance(rec, dict) else ""
            for owner, repo in GITHUB_LINK.findall(text):
                _add(found, owner, repo, name, words, title, WALLET.findall(text))
                mine.add(f"{owner}/{repo}".lower())
        counts[name] = len(mine)
    # Curated lists (row 208): a line naming Base is a record; its GitHub links are candidates, never the list itself.
    mine, answered = set(), False
    for lst in AWESOME_LISTS:
        status, text = reader.get(f"{RAW}/{lst}/HEAD/README.md")
        if status != 200 or not isinstance(text, str):
            continue
        answered = True
        for line in text.splitlines():
            if not BASE.search(line):
                continue
            for owner, repo in GITHUB_LINK.findall(line):
                if f"{owner}/{repo}".lower() != lst.lower():
                    _add(found, owner, repo, "awesome-lists", line[:300])
                    mine.add(f"{owner}/{repo}".lower())
    seen["awesome-lists"] = "read" if answered else "not read"
    if answered:
        counts["awesome-lists"] = len(mine)
    # GitHub's own search: repository topics (keyless), and code search (GitHub answers it only with a token).
    for lane, queries, path in (("github-topics", TOPIC_QUERIES, "repositories"), ("github-code", CODE_QUERIES, "code")):
        if lane == "github-code" and not reader.token and reader.fixtures is None:
            seen[lane] = "not read: code search needs the workflow token"
            continue
        mine, answered = set(), False
        for q in queries:
            try:
                status, data = gh_read(reader, f"{GH}/search/{path}?q={urllib.parse.quote(q)}&per_page=50")
            except RateLimited:
                break
            if not isinstance(data, dict):
                continue
            answered = True
            for item in data.get("items") or []:
                r = (item.get("repository") if path == "code" else item) or {}
                full = r.get("full_name") if isinstance(r, dict) else None
                if not isinstance(full, str) or "/" not in full:
                    continue
                owner, repo = full.split("/", 1)
                text = f"{r.get('description') or ''} {' '.join(r.get('topics') or [])}"
                _add(found, owner, repo, lane, text, str(r.get("name") or ""))
                mine.add(full.lower())
        seen[lane] = "read" if answered else "not read"
        if answered:
            counts[lane] = len(mine)
    return found, seen, counts


def licence_of(reader, repo, sha, meta, files):
    """None for an open licence, else "licence" (none found) or "licence: not open" (source-available terms)."""
    spdx = str((meta.get("license") or {}).get("spdx_id") or "").lower()
    if spdx in NOT_OPEN_SPDX:
        return "licence: not open"
    if spdx in OPEN_SPDX:
        return None
    # NOASSERTION, "other", or none: GitHub could not name it, so the file at the pinned commit is read.
    named = sorted((f for f in files if "/" not in f and LICENCE_FILE.match(f)), key=lambda f: (len(f), f))[:3]
    seen_open = False
    for path in named:
        status, text = reader.get(f"{RAW}/{repo}/{sha}/{urllib.parse.quote(path)}")
        if status != 200:
            continue
        if NOT_OPEN_TEXT.search(text):
            return "licence: not open"
        seen_open = seen_open or any(p.search(text) for p in OPEN_TEXT)
    return None if seen_open else "licence"


def screen(reader, repo, hit, hive_wallets, now, listed=None):
    """(None, entry) when it passes, else (the first criterion it fails, extra). Raises RateLimited. `listed`: a seed
    entry being re-screened; its own install and test commands (written for it, in its own folder) stand for
    outside_detect's pick in criterion 4, and its test files still have to be in the tree."""
    status, meta = gh_read(reader, f"{GH}/repos/{repo}")
    if meta is None:
        return ("not readable: 404" if status in (404, 451) else "not readable: private" if status == 403 else "not readable: read error"), None
    if meta.get("private"):
        return "not readable: private", None
    if meta.get("archived"):
        return "not readable: archived", None
    repo = meta.get("full_name") or repo
    if outside_record.is_hive(repo):
        return "hive-run", None
    if hit["wallets"] & hive_wallets:
        return "hive-run", None
    if meta.get("fork"):
        upstream = ((meta.get("source") or meta.get("parent") or {}).get("full_name"))
        return "fork", {"upstream": upstream} if isinstance(upstream, str) else None
    words = f"{hit['text']} {meta.get('description') or ''} {' '.join(meta.get('topics') or [])}"
    if not BASE.search(words):
        return "base", None
    branch = meta.get("default_branch") or "main"
    status, head = gh_read(reader, f"{GH}/repos/{repo}/commits/{urllib.parse.quote(branch)}")
    sha = (head or {}).get("sha")
    when = (((head or {}).get("commit") or {}).get("committer") or {}).get("date")
    if not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha) and isinstance(when, str)):
        return ("not readable: 404" if status == 404 else "not readable: read error"), None
    if (now - outside_record.parse(when)).days > FRESH_DAYS:
        return "recent commit", None
    status, tree = gh_read(reader, f"{GH}/repos/{repo}/git/trees/{sha}?recursive=1")
    if not tree or tree.get("truncated") and not tree.get("tree"):
        return "not readable: read error", None
    files = {t["path"] for t in tree.get("tree", []) if t.get("type") == "blob" and isinstance(t.get("path"), str)}
    why = licence_of(reader, repo, sha, meta, files)
    if why:
        return why, None
    if any(BINARY.search(f) for f in files):
        return "native binaries", None
    tests = [f for f in files if TEST_FILE.search(f) and "node_modules/" not in f]
    promo = len(PROMO.findall(f"{hit['title']} {meta.get('description') or ''} {' '.join(meta.get('topics') or [])}"))
    if promo >= 2 or (promo and not tests):
        return "token promo", None
    if not tests:
        return "self-test", None
    if listed and listed.get("install") and listed.get("test"):
        return None, {"repo": repo, "commit": sha}
    got = outside_detect.detect(files, lambda path: (lambda r: r[1] if r[0] == 200 else None)(reader.get(f"{RAW}/{repo}/{sha}/{path}")) if path in files else None)
    if "install" not in got:
        return "self-test", None
    return None, {"repo": repo, "name": (hit["title"] or repo.split("/")[1])[:80], "commit": sha, "dir": got["dir"], "install": got["install"],
                  **({"build": got["build"]} if got.get("build") else {}), "test": got["test"], "source": f"{' + '.join(hit['sources'])} screen, {now.strftime('%Y-%m-%d')}", "_tests": len(tests), "_sources": len(hit["sources"])}


def ran_this_week(root, now):
    """A batch that read at least one source in the last 6 days: the schedule and the agents service's Wednesday dispatch
    both start one, and only the first counts (pace never doubles)."""
    for r in _lines(root):
        try:
            at = outside_record.parse(r["at"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        if r.get("kind") != "rescreen" and (now - at).total_seconds() < 6 * 86400 and any(v == "read" for v in (r.get("sources") or {}).values()):
            return True
    return False


def _lines(root):
    try:
        text = (pathlib.Path(root) / "outside" / "batches.jsonl").read_text()
    except OSError:
        return []
    out = []
    for l in text.splitlines():
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if isinstance(r, dict):
            out.append(r)
    return out


def _load(root, name, empty):
    try:
        data = json.loads((pathlib.Path(root) / "outside" / name).read_text())
        return data if isinstance(data, dict) else empty
    except (OSError, ValueError):
        return empty


def _dump(root, name, data):
    (pathlib.Path(root) / "outside" / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def order_key(repo, day):
    """The screening order inside one wait: a hash of the repository and the batch's day, never the name."""
    return hashlib.sha256(f"{repo.lower()}|{day}".encode()).hexdigest()


def _listed_hit(found, entry):
    """A listed entry's catalog words for its re-screen: what the catalogs say of it now, else its seed record."""
    hit = next((v for k, v in found.items() if k.lower() == entry["repo"].lower()), None)
    return hit or {"sources": [], "text": f"{entry.get('name') or ''} {entry.get('source') or ''}", "wallets": set(), "title": entry.get("name") or ""}


def rescreen(reader, root=".", now=None, found=None, write=True):
    """Every listed entry, through the same screen. Never removes one: what fails is printed and kept on the line."""
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    seed = json.loads((root / "outside" / "seed.json").read_text())
    withdrawn = outside_record.load_withdrawn(root)
    hive_wallets = _hive_wallets(root)
    before = dict(reader.calls)
    if found is None:
        found = candidates(reader)[0]
    out, stopped = {}, None
    for e in seed["entries"]:
        if outside_record.withdrawn_hash(e["repo"]) in withdrawn:
            continue
        if stopped:
            out[e["repo"]] = "not screened: " + stopped
            continue
        try:
            why, extra = screen(reader, e["repo"], _listed_hit(found, e), hive_wallets, now, listed=e)
        except RateLimited:
            stopped = "rate limit"
            out[e["repo"]] = "not screened: rate limit"
            continue
        out[e["repo"]] = "ok" if why is None else (f"fork of {extra['upstream']}" if why == "fork" and extra else why)
    line = {"kind": "rescreen", "at": outside_record.stamp_of(now), "entries": out,
            "calls": {h: n - before.get(h, 0) for h, n in reader.calls.items() if n - before.get(h, 0)}}
    if write:
        _append(root, line)
    return line


def _hive_wallets(root):
    try:
        return {w.lower() for w in json.loads((pathlib.Path(root) / "outside" / "hive-wallets.json").read_text()).get("wallets", [])}
    except (OSError, ValueError):
        return set()


def run(reader, root=".", now=None, force=False):
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not force and ran_this_week(root, now):
        return {"at": outside_record.stamp_of(now), "skipped": "a batch already ran in the last 6 days", "sources": {}}, []
    seed_path = root / "outside" / "seed.json"
    seed = json.loads(seed_path.read_text())
    listed = {e["repo"].lower() for e in seed["entries"]}
    withdrawn = outside_record.load_withdrawn(root)
    hive_wallets = _hive_wallets(root)
    batch = max([int(e.get("batch") or 0) for e in seed["entries"]] + [0]) + 1
    day = now.strftime("%Y-%m-%d")
    found, seen, counts = candidates(reader)
    line = {"at": outside_record.stamp_of(now), "batch": batch, "added": 0, "considered": 0, "held_by_owner_cap": 0,
            "refused": {c: 0 for c in CRITERIA}, "sources": seen, "repos_by_source": counts}
    if not any(v == "read" for v in seen.values()):
        line["refused"] = {}
        line["calls"] = dict(reader.calls)
        _append(root, line)
        return line, []
    rescreen(reader, root, now, found)
    refused = _load(root, "refused.json", {"v": 1, "entries": {}})
    refused.setdefault("entries", {})
    pool = _load(root, "candidates.json", {"v": 1, "entries": {}})
    seen_before = pool.get("entries") or {}
    # The pool this run: every catalog candidate not listed and not withdrawn, with when it was first seen.
    now_pool = {}
    for repo in found:
        k = repo.lower()
        if k in listed or outside_record.withdrawn_hash(repo) in withdrawn:
            continue
        prev = seen_before.get(k) or {}
        now_pool[k] = {"repo": repo, "first_batch": prev.get("first_batch", batch), "first_seen": prev.get("first_seen", day), "screened_batch": prev.get("screened_batch")}

    def fresh_refusal(k):
        r = refused["entries"].get(k)
        try:
            return bool(r) and (now - outside_record.parse(r["at"])).days < REFUSED_DAYS
        except (KeyError, TypeError, ValueError, AttributeError):
            return False
    queue = sorted((k for k in now_pool if not fresh_refusal(k)), key=lambda k: (now_pool[k]["first_batch"], order_key(k, day)))
    skipped_refused = sum(1 for k in now_pool if fresh_refusal(k))
    passed, stopped = [], None
    while queue:
        k = queue.pop(0)
        if not reader.room():
            stopped = "the published read line"
            break
        repo = now_pool[k]["repo"]
        hit = next(v for r, v in found.items() if r.lower() == k)
        try:
            why, entry = screen(reader, repo, hit, hive_wallets, now)
        except RateLimited:
            stopped = "rate limit"
            break
        line["considered"] += 1
        now_pool[k]["screened_batch"] = batch
        if why:
            line["refused"][why] += 1
            if why not in TRANSIENT:
                refused["entries"][k] = {"repo": repo, "reason": why, "at": outside_record.stamp_of(now)}
            up = (entry or {}).get("upstream") if why == "fork" else None
            if up and up.lower() not in listed and up.lower() not in now_pool and outside_record.withdrawn_hash(up) not in withdrawn:
                found[up] = {"sources": list(hit["sources"]), "text": hit["text"], "wallets": set(hit["wallets"]), "title": ""}
                now_pool[up.lower()] = {"repo": up, "first_batch": batch, "first_seen": day, "screened_batch": None}
                queue.insert(0, up.lower())
        elif entry["repo"].lower() not in listed and outside_record.withdrawn_hash(entry["repo"]) not in withdrawn:
            passed.append(entry)
            listed.add(entry["repo"].lower())
    passed.sort(key=lambda e: (-e["_sources"], -e["_tests"], order_key(e["repo"], day)))
    owners = {}
    for e in seed["entries"]:
        o = e["repo"].split("/")[0].lower()
        owners[o] = owners.get(o, 0) + 1
    new, this_batch = [], {}
    for e in passed:
        o = e["repo"].split("/")[0].lower()
        total = len(seed["entries"]) + len(new) + 1
        if len(new) >= MOST:
            continue
        if this_batch.get(o, 0) >= OWNER_MOST or (owners.get(o, 0) + 1) > max(1, int(OWNER_SHARE_MOST * total)):
            line["held_by_owner_cap"] += 1
            now_pool[e["repo"].lower()]["screened_batch"] = None  # passed but not added: it waits for a later batch
            continue
        clean = {k2: v for k2, v in e.items() if not k2.startswith("_")}
        clean.update(added=day, batch=batch)
        new.append(clean)
        this_batch[o] = this_batch.get(o, 0) + 1
        owners[o] = owners.get(o, 0) + 1
    for e in new:
        now_pool.pop(e["repo"].lower(), None)
    seed["entries"].extend(new)
    if new:
        seed_path.write_text(json.dumps(seed, indent=2) + "\n")
    line["added"] = len(new)
    line["passed_not_added"] = max(0, len(passed) - len(new))
    line["skipped_refused_lately"] = skipped_refused
    line["unscreened"] = sum(1 for v in now_pool.values() if v.get("screened_batch") is None)
    if stopped:
        line["stopped"] = stopped
    line["calls"] = dict(reader.calls)
    refused["entries"] = {k: v for k, v in refused["entries"].items() if isinstance(v, dict) and v.get("at") and (now - outside_record.parse(v["at"])).days < 60}
    _dump(root, "refused.json", refused)
    _dump(root, "candidates.json", {"v": 1, "batch": batch, "entries": now_pool})
    _append(root, line)
    return line, [e["repo"] for e in new]


def _append(root, line):
    with open(pathlib.Path(root) / "outside" / "batches.jsonl", "a") as out:
        out.write(json.dumps(line, sort_keys=True) + "\n")


def check(root="."):
    """Guard 440. Returns the list of failures (empty when it holds)."""
    root = pathlib.Path(root)
    bad = []
    seed = json.loads((root / "outside" / "seed.json").read_text())
    withdrawn = outside_record.load_withdrawn(root)
    entries = [e for e in seed["entries"] if outside_record.withdrawn_hash(e["repo"]) not in withdrawn]
    owners = {}
    for e in entries:
        o = e["repo"].split("/")[0].lower()
        owners[o] = owners.get(o, 0) + 1
    for o, n in sorted(owners.items()):
        if entries and n / len(entries) > OWNER_SHARE_MOST:
            bad.append(f"owner {o} holds {n} of {len(entries)} listed entries (over {int(OWNER_SHARE_MOST * 100)}%)")
    pool = _load(root, "candidates.json", {"v": 1, "entries": {}})
    batch = int(pool.get("batch") or 0)
    for k, v in sorted((pool.get("entries") or {}).items()):
        if v.get("screened_batch") is None and batch - int(v.get("first_batch") or batch) + 1 >= UNSCREENED_BATCHES_MOST:
            bad.append(f"candidate {v.get('repo') or k} has waited unscreened since batch {v.get('first_batch')} ({UNSCREENED_BATCHES_MOST} batches)")
    for line in _lines(root):
        for host, n in (line.get("calls") or {}).items():
            most = CALLS_PER_BATCH.get(host, CALLS_PER_CATALOG)
            if isinstance(n, int) and n > most:
                bad.append(f"the run of {line.get('at')} read {host} {n} times (the published line is {most})")
    return bad


def self_test():
    import copy, shutil, tempfile
    base = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "outside-batch"
    fixtures = json.loads((base / "responses.json").read_text())
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    now = datetime.datetime(2026, 12, 4, 9, 0, tzinfo=datetime.timezone.utc)
    dirs = []

    def fresh(seed_file=None, seed_data=None):
        d = pathlib.Path(tempfile.mkdtemp(prefix="outside-batch-"))
        dirs.append(d)
        (d / "outside").mkdir()
        if seed_data is not None:
            (d / "outside" / "seed.json").write_text(json.dumps(seed_data))
        else:
            shutil.copy(seed_file or base / "seed.json", d / "outside" / "seed.json")
        shutil.copy(base / "withdrawn.json", d / "outside" / "withdrawn.json")
        (d / "outside" / "hive-wallets.json").write_text(json.dumps({"wallets": ["0x0Adb5f9299344bF4E1862713cABACe0258e32673"]}))
        return d
    d = fresh()
    line, new = run(Reader(fixtures), d, now)
    ok(sorted(new) == ["good-org/pay-mcp", "solo/x402-tools"], f"the two passing repositories: {new}")
    # Row 208's awesome-list lane: a Base line's links are candidates, a line without Base and the list itself are not.
    aw = dict(fixtures)
    aw[f"{RAW}/xpaysh/awesome-x402/HEAD/README.md"] = {"body": "# Awesome X402\n\nSee [the list](https://github.com/xpaysh/awesome-x402) on Base.\n"
                                                         "- [Pay MCP](https://github.com/good-org/pay-mcp) - x402 payments for MCP on Base.\n"
                                                         "- [No chain](https://github.com/nobase/tool) - x402 on another chain.\n"}
    found_a, seen_a, counts_a = candidates(Reader(aw))
    ok(seen_a.get("awesome-lists") == "read" and "awesome-lists" in (found_a.get("good-org/pay-mcp") or {}).get("sources", [])
       and "nobase/tool" not in found_a and "xpaysh/awesome-x402" not in found_a and counts_a.get("awesome-lists") == 1,
       f"the awesome-list lane: {seen_a.get('awesome-lists')}, {counts_a.get('awesome-lists')}, {sorted(k for k, v in found_a.items() if 'awesome-lists' in v['sources'])}")
    ok(new[0] == "good-org/pay-mcp", f"two sources and more tests come first: {new}")
    ok(line["batch"] == 1 and line["added"] == 2, f"batch 1 adds 2: {line}")
    r = line["refused"]
    want = {"base": 1, "licence": 1, "licence: not open": 1, "self-test": 1, "recent commit": 1, "native binaries": 1, "hive-run": 2, "token promo": 2,
            "not readable: 404": 1, "not readable: archived": 1, "not readable: private": 1, "fork": 1}
    ok({k: v for k, v in r.items() if v} == want, f"each criterion refuses its case: {r}")
    ok(line["sources"]["x402scan"].startswith("not read") and line["sources"]["autonomo"] == "not read" and line["sources"]["mcp-registry"] == "read", f"sources: {line['sources']}")
    seed = json.loads((d / "outside" / "seed.json").read_text())
    e = next(x for x in seed["entries"] if x["repo"] == "good-org/pay-mcp")
    ok(e["commit"] == "1" * 40 and e["install"] == "npm ci --ignore-scripts" and e.get("build") == "npm ci --offline" and e["test"] == "npm test" and e["added"] == "2026-12-04" and e["batch"] == 1, f"the entry: {e}")
    ok(not any(x["repo"] == "gone/withdrawn-tool" for x in seed["entries"]), "a withdrawn repository is never re-added")
    ok(sum(1 for x in seed["entries"] if x["repo"].lower() == "listed/already") == 1, "a listed repository is not added twice")
    # NOASSERTION: the licence file at the pinned commit decides (MIT text passes, a BSL text is refused as not open).
    ok(any(x["repo"] == "solo/x402-tools" for x in seed["entries"]), "NOASSERTION with an MIT LICENSE file passes")
    # A fork is screened as its upstream, in the same run.
    ok(r["fork"] == 1 and "upstream/real" not in new, f"a fork is refused and its upstream screened: {r}")
    # The calls are counted per host and written on the line; the source with no GitHub link says 0 repositories.
    ok(line["calls"].get("api.github.com", 0) > 0 and line["calls"].get("raw.githubusercontent.com", 0) > 0, f"calls by host: {line.get('calls')}")
    ok(line["repos_by_source"].get("bazaar") == 0 and line["repos_by_source"].get("mcp-registry", 0) >= 10, f"a source that answered with no GitHub link records 0: {line['repos_by_source']}")
    # The re-screen of the listed entries came first, as its own line, and removes nothing.
    lines = _lines(d)
    ok(lines[0].get("kind") == "rescreen" and lines[0]["entries"].get("listed/already") == "not readable: 404", f"the re-screen line: {lines[0]}")
    # A listed entry's own commands stand for criterion 4's pick (a monorepo whose tests sit in a folder).
    mono = dict(fixtures)
    mono[f"{RAW}/good-org/pay-mcp/{'1' * 40}/package.json"] = {"body": {"name": "root", "private": True}}
    d9 = fresh(seed_data={"v": 1, "entries": [{"repo": "good-org/pay-mcp", "commit": "1" * 40, "dir": "typescript", "install": "npm ci", "test": "npm test"}]})
    ok(rescreen(Reader(mono), d9, now)["entries"] == {"good-org/pay-mcp": "ok"}, "a listed entry's own commands pass criterion 4")
    ok(screen(Reader(mono), "good-org/pay-mcp", {"sources": ["mcp-registry"], "text": "x402 Base", "wallets": set(), "title": ""}, set(), now)[0] == "self-test", "a candidate with no pickable command is refused")
    ok(_lines(d9)[-1]["calls"].get("registry.modelcontextprotocol.io") == 1, "the re-screen line counts its catalog reads")
    # Refusals are remembered, the transient ones are not.
    refused = _load(d, "refused.json", {})
    ok("nolic/x" in refused["entries"] and refused["entries"]["nolic/x"]["reason"] == "licence", f"a refusal is kept: {sorted(refused['entries'])}")
    # (a) Next week, last week's refusals are not screened again (14 days), so they use none of the reads. (The fork's
    # upstream joined last week's run from the fork, not from a catalog, so it is not in this week's pool: hence - 1.)
    first_considered = line["considered"]
    line5, _ = run(Reader(fixtures), d, now + datetime.timedelta(days=7))
    ok(not line5.get("skipped") and line5["batch"] == 2, f"the next week's batch runs: {line5.get('batch')}")
    ok(line5["considered"] == 0 and line5["skipped_refused_lately"] == first_considered - line["added"] - 1, f"last week's refusals are not screened again: {line5}")
    line6, _ = run(Reader(fixtures), d, now + datetime.timedelta(days=21), force=True)
    ok(line6["considered"] > 0, f"after 14 days a refusal is screened again: {line6['considered']}")
    # The cap: with eleven passing from eleven owners, ten are added; from one owner, one.
    many = dict(fixtures)
    links = []
    for i in range(11):
        repo = f"many{i:02d}/r"
        links.append({"repository": {"url": f"https://github.com/{repo}"}, "description": "x402 on Base"})
        for k, v in fixtures.items():
            if "good-org/pay-mcp" in k:
                many[k.replace("good-org/pay-mcp", repo)] = json.loads(json.dumps(v).replace("good-org/pay-mcp", repo))
    many[SOURCES["mcp-registry"]] = {"body": {"servers": [{"server": x} for x in links]}}
    many[SOURCES["agentic-market"]] = {"body": {"services": []}}
    many_seed = {"v": 1, "entries": [{"repo": f"o{i}/b", "commit": "0" * 40, "batch": 0} for i in range(40)]}
    d2 = fresh(seed_data=many_seed)
    line2, new2 = run(Reader(many), d2, now)
    ok(len(new2) == MOST and line2["passed_not_added"] == 1, f"ten a batch at most: {len(new2)}, {line2.get('passed_not_added')}")
    one = dict(many)
    one_links = [{"repository": {"url": f"https://github.com/same/r{i}"}, "description": "x402 on Base"} for i in range(3)]
    for i in range(3):
        for k, v in fixtures.items():
            if "good-org/pay-mcp" in k:
                one[k.replace("good-org/pay-mcp", f"same/r{i}")] = json.loads(json.dumps(v).replace("good-org/pay-mcp", f"same/r{i}"))
    one[SOURCES["mcp-registry"]] = {"body": {"servers": [{"server": x} for x in one_links]}}
    d2b = fresh(seed_data=many_seed)
    line2b, new2b = run(Reader(one), d2b, now)
    ok(len(new2b) == 1 and line2b["held_by_owner_cap"] == 2, f"one a batch per owner: {new2b}, {line2b.get('held_by_owner_cap')}")
    pool = _load(d2b, "candidates.json", {})
    ok(sum(1 for v in pool["entries"].values() if v["screened_batch"] is None) == 2, "an owner's held repositories wait for a later batch")
    # The order is a hash of the repository and the day, not the name: two days give two orders.
    names = [f"a{i:02d}/x" for i in range(20)]
    o1 = sorted(names, key=lambda k: order_key(k, "2026-12-09"))
    o2 = sorted(names, key=lambda k: order_key(k, "2026-12-16"))
    ok(o1 != sorted(names) and o1 != o2, "the screening order is a hash of repository and day")
    # (b) A source that answers with no GitHub link records 0 repositories from it.
    zero = dict(fixtures)
    zero[SOURCES["agentic-market"]] = {"body": {"services": [{"name": "No link here", "networks": ["Base"]}]}}
    d4 = fresh()
    line7, _ = run(Reader(zero), d4, now)
    ok(line7["repos_by_source"].get("agentic-market") == 0 and line7["sources"]["agentic-market"] == "read", f"0 repositories from agentic-market: {line7['repos_by_source']}")
    # A rate limit stops the screen, is never a refusal and is never remembered.
    limited = dict(fixtures)
    limited[f"{GH}/repos/nobase/x"] = {"status": 403, "body": "API rate limit exceeded", "headers": {"X-RateLimit-Remaining": "0"}}
    d5 = fresh()
    line8, _ = run(Reader(limited), d5, now)
    rr = _load(d5, "refused.json", {})["entries"]
    ok(line8.get("stopped") == "rate limit" and "nobase/x" not in rr and not any(k.startswith("not readable") and k.endswith("limit") for k in line8["refused"]),
       f"a rate limit stops the run and refuses nothing: {line8.get('stopped')}, {sorted(rr)}")
    # The published read line: a reader with almost no room screens nothing more.
    d6 = fresh()
    tight = Reader(fixtures)
    tight.calls = {"api.github.com": CALLS_PER_BATCH["api.github.com"] - 2}
    line9, new9 = run(tight, d6, now)
    ok(line9.get("stopped") == "the published read line" and line9["considered"] == 0 and new9 == [], f"the read line stops the screen: {line9.get('stopped')}")
    # No source answers: nothing is added and the line says so.
    d3 = fresh()
    line3, new3 = run(Reader({}), d3, now)
    ok(new3 == [] and all(v != "read" for v in line3["sources"].values()), "no source read: nothing added")
    # Twice in one week (the schedule and the agents service's dispatch): the second adds nothing.
    line4, new4 = run(Reader(fixtures), d, now + datetime.timedelta(days=7, hours=3))
    ok(new4 == [] and line4.get("skipped"), f"a second batch in the same week adds nothing: {line4}")
    # Guard 440: an owner over 20%, a candidate waiting 3 batches, reads past the line.
    d7 = fresh(seed_data={"v": 1, "entries": [{"repo": "big/a", "commit": "0" * 40}, {"repo": "big/b", "commit": "0" * 40}] + [{"repo": f"o{i}/x", "commit": "0" * 40} for i in range(6)]})
    _dump(d7, "candidates.json", {"v": 1, "batch": 4, "entries": {"late/x": {"repo": "late/x", "first_batch": 2, "screened_batch": None}, "new/x": {"repo": "new/x", "first_batch": 4, "screened_batch": None}}})
    _append(d7, {"at": "2026-12-09T09:00:00Z", "calls": {"api.github.com": CALLS_PER_BATCH["api.github.com"] + 1, "registry.modelcontextprotocol.io": 3}})
    found440 = check(d7)
    ok(any("owner big" in f for f in found440) and any("late/x" in f for f in found440) and not any("new/x" in f for f in found440)
       and any("api.github.com" in f for f in found440) and len(found440) == 3, f"guard 440 finds the three: {found440}")
    d8 = fresh(seed_data={"v": 1, "entries": [{"repo": f"o{i}/x", "commit": "0" * 40} for i in range(10)]})
    ok(check(d8) == [], f"guard 440 holds on a clean list: {check(d8)}")
    # The words of criterion 8: the reviewed list, and words that name a tool's job are not promotion.
    ok(len(PROMO.findall("Pump.fun degen giveaway")) == 3 and not PROMO.findall("x402 sniper trading bot token"), "criterion 8's words")
    for path in dirs:
        shutil.rmtree(path, ignore_errors=True)
    # Guard 437 (2 Dec 2026 update, row 206): before the outside list widens, the sandbox's three refusal fixtures (an
    # environment read, a socket, a write outside the folder) must each end "ran, refused", and the clean one must not.
    import outside_sandbox
    ok(outside_sandbox.self_test() == 0, "guard 437: an outside-sandbox fixture was not refused (or the clean one was)")
    # Row 206 (5 Dec): two-stage installs. Every install string of outside/seed.json and of the detector's fixed list
    # fetches only (scripts/outside_stages.py), and the lifecycle fixture's root postinstall, dependency postinstall and
    # dependency bin leave no marker after Stage 1 and connect no socket in Stage 2.
    import outside_stages
    found206 = outside_stages.guard()
    for f in found206:
        print("row 206:", f)
    ok(not found206, f"row 206: {len(found206)} failing (an install string without its flag, a marker after Stage 1, or a socket in Stage 2)")
    for b in bad:
        print("FAIL", b)
    print(f"outside_batch self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--check"]:
        found = check()
        for f in found:
            print("FAIL", f)
        print(f"guard 440: {'holds' if not found else f'{len(found)} failing'}")
        return 1 if found else 0
    reader = Reader(token=os.environ.get("GITHUB_TOKEN"))
    if argv[:1] == ["rescreen"]:
        line = rescreen(reader)
        print(json.dumps(line, sort_keys=True))
        for repo, what in line["entries"].items():
            if what != "ok":
                print(f"rescreen: {repo}: {what}", file=sys.stderr)
        return 0
    if argv[:1] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    line, new = run(reader, force="--force" in argv)
    print(json.dumps(line, sort_keys=True))
    for l in _lines(".")[-2:]:
        for repo, what in (l.get("entries") or {}).items() if l.get("kind") == "rescreen" else ():
            if what != "ok":
                print(f"rescreen: {repo}: {what}", file=sys.stderr)
    if "--out-new" in argv:
        pathlib.Path(argv[argv.index("--out-new") + 1]).write_text("".join(f"{r}\n" for r in new))
    if line.get("skipped"):
        return 0
    return 0 if any(v == "read" for v in line["sources"].values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
