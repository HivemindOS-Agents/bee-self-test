#!/usr/bin/env python3
"""Committed agent code (1 Dec 2026 dev update, section 102, rows 181 and 182, HB-128 and HB-127; guards 403 and 405).

Guard 403 (row 181): a tool for an ask that handles keys never commits one. 547 picked TEESimulator#329 (a keybox whose
private key is PKCS#8) as build-potential on 30 Nov; a tool for it would naturally commit a sample keybox. A PEM
private-key block or a keybox XML in any file under tools/ or fixtures/ of an agent repository fails, test folders
included: a tool in this class makes throwaway keys inside its test at run time.

Guard 405 (row 182): the agents service's repository writer cleaned every file it committed, so a tool's own test
literals were rewritten: hivepunk-864's tools/card-claim-check/self_test.py had its loopback and private-network test
addresses turned into "[redacted]" (db93933, then 01ef88b after its fifth fix: lines 4, 136, 139 and 142), and the check
could never pass. The writer now commits tools/ and fixtures/ as the agent wrote them, or refuses with a reason (core
secret-scrub.ts scrubCommittedRefusal holds the same two key patterns as KEY_MATERIAL below). A tools/**/*.py line with a
"[redacted]" the agent did not write fails: an occurrence is the agent's own only when it is a quoted mention inside a
comment or a docstring-like string ('[redacted]', "[redacted]" or `[redacted]` within prose), which the writer never
produced (it replaced a match, never one with quotes around it). The mark anywhere in code or inside a string that is
a value (a call's argument, a list item), or unquoted in prose (864's docstring: "the two failed", the mark, "server
rewrites"), is the writer's. One value is the agent's own: a string that is exactly the mark, given as the replacement
of a substitution (a compiled pattern's .sub or .subn first argument, re.sub's or re.subn's second, str.replace's second,
or repl=). The writer put the mark where a secret-shaped literal stood, and no tool substitutes a secret into text;
hivepunk-310's tools/pre-edit-test-replay/replay.py (e7fe7e5, 14 Dec 2026) scrubs its own output that way and failed the
check on every run. 632's label in a (pattern, label) tuple and 864's is_ip_literal_host call stay the writer's.

    python3 scripts/committed_code.py --self-test       the fixtures (no network): fixtures/committed-code/
    python3 scripts/committed_code.py --lint DIR...     each DIR is one agent repository's checkout
    python3 scripts/committed_code.py --org ORG         every hivepunk-* and agent-* repository in ORG's own public
                                                        listing, its default branch read as one archive (fail_closed.py's
                                                        reader: read-only, nothing run, text files of at most 1 MB)

Exit 0: none. 1: one or more, each named repo/path:line and its guard. 2: something could not be read (never a pass).
"""
import io
import json
import os
import re
import sys
import tarfile
import tokenize
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fail_closed as fc  # noqa: E402  (the archive reader and its certificate rule, one copy)
import security_hygiene as sh  # noqa: E402  (the org listing, one copy)

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "..", "fixtures", "committed-code")
AGENT_REPO = re.compile(r"^(?:hivepunk|agent)-[A-Za-z0-9._-]{1,90}$")
# The agents service's copy is core secret-scrub.ts SCRUB_COMMITTED_KEY_PATTERNS: the whole thing, never a header alone,
# so a checker's own pattern for a key header is not key material. Written so that this file does not match itself.
KEY_MATERIAL = (
    ("keybox_xml", re.compile(r"<Android" r"Attestation\b|<Key" r"box\b[^>]*>[\s\S]*?<Private" r"Key\b", re.I)),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE " r"KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE " r"KEY-----")),
)
MARK = "[" "redacted" "]"
QUOTED_MENTION = re.compile(r"(['\"`])" + re.escape(MARK) + r"\1")
MAX_FILE = fc.MAX_FILE


def guarded(path):
    """Guard 403 reads every file under tools/ or fixtures/ (test folders too); 405 reads tools/**/*.py."""
    p = path.replace("\\", "/").lstrip("/")
    return p.startswith("tools/") or p.startswith("fixtures/")


def key_material(where, text):
    """[(where:line, guard name)] for each key block or keybox in one file, at the line it starts on."""
    out = []
    for name, rx in KEY_MATERIAL:
        for m in rx.finditer(text):
            out.append((f"{where}:{text.count(chr(10), 0, m.start()) + 1}", f"guard 403 {name}"))
            break
    return out


def _string_body(token_text):
    """A Python string token's body without its prefix and quotes."""
    m = re.match(r"^[rRbBuUfF]{0,2}('''|\"\"\"|'|\")", token_text)
    if not m:
        return token_text, 0
    q = m.group(1)
    return token_text[m.end():len(token_text) - len(q)], m.end()


SUBSTITUTIONS = {"sub": 0, "subn": 0, "replace": 1}  # the replacement's position; re.sub / re.subn take it second


def substitution_replacements(tokens):
    """Indexes of STRING tokens that are a substitution's replacement argument (see the docstring, guard 405)."""
    out, stack = set(), []  # stack: [replacement position or None, current argument index, saw a keyword name]
    for i, tok in enumerate(tokens):
        if tok.type == tokenize.OP and tok.string in "([{":
            pos = None
            if tok.string == "(" and i >= 2 and tokens[i - 1].type == tokenize.NAME and tokens[i - 1].string in SUBSTITUTIONS \
                    and tokens[i - 2].type == tokenize.OP and tokens[i - 2].string == ".":
                pos = SUBSTITUTIONS[tokens[i - 1].string]
                if pos == 0 and i >= 3 and tokens[i - 3].type == tokenize.NAME and tokens[i - 3].string == "re":
                    pos = 1
            stack.append([pos, 0])
        elif tok.type == tokenize.OP and tok.string in ")]}":
            if stack:
                stack.pop()
        elif tok.type == tokenize.OP and tok.string == "," and stack:
            stack[-1][1] += 1
        elif tok.type == tokenize.STRING and stack and stack[-1][0] is not None and _string_body(tok.string)[0] == MARK:
            pos, arg = stack[-1]
            prev = tokens[i - 1]
            keyword = prev.type == tokenize.OP and prev.string == "=" and tokens[i - 2].string == "repl"
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            whole = nxt is not None and nxt.type == tokenize.OP and nxt.string in ",)"
            starts = prev.type == tokenize.OP and prev.string in "(,="
            if whole and starts and (keyword or (arg == pos and not (prev.string == "="))):
                out.add(i)
    return out


def redacted_lines(where, text):
    """[(where:line, "guard 405 ...")] for each tools/**/*.py line holding a "[redacted]" its agent did not write."""
    if MARK not in text:
        return []
    found = {}
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        tokens = None
    if tokens is None:
        # A file that does not tokenize: a line is the agent's own only when every occurrence is a quoted mention.
        for n, line in enumerate(text.splitlines(), 1):
            if MARK in line and line.count(MARK) != len(QUOTED_MENTION.findall(line)):
                found[n] = "guard 405 redacted_not_written_by_agent"
        return [(f"{where}:{n}", why) for n, why in sorted(found.items())]
    covered = set()
    prev_significant = None
    replacements = substitution_replacements(tokens)
    for index, tok in enumerate(tokens):
        if index in replacements:
            covered.add(tok.start[0])
            prev_significant = tok.type
            continue
        if tok.type in (tokenize.COMMENT, tokenize.STRING):
            body, offset = (tok.string[1:], 1) if tok.type == tokenize.COMMENT else _string_body(tok.string)
            # Prose: a comment, or a string that stands alone as a statement (a docstring or a bare block string).
            prose = tok.type == tokenize.COMMENT or prev_significant in (None, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)
            line, col = tok.start
            start = 0
            while True:
                i = body.find(MARK, start)
                if i < 0:
                    break
                n = line + body.count("\n", 0, i)
                covered.add(n)
                mention = prose and i > 0 and i + len(MARK) < len(body) and body[i - 1] == body[i + len(MARK)] and body[i - 1] in "'\"`"
                if not mention:
                    found[n] = "guard 405 redacted_not_written_by_agent"
                start = i + len(MARK)
        if tok.type not in (tokenize.NL, tokenize.COMMENT):
            prev_significant = tok.type
    # An occurrence outside any string or comment (bare code) is never the agent's mention.
    for n, line in enumerate(text.splitlines(), 1):
        if MARK in line and n not in covered:
            found[n] = "guard 405 redacted_not_written_by_agent"
    return [(f"{where}:{n}", why) for n, why in sorted(found.items())]


def scan_file(where, path, data):
    """Every finding in one file of an agent repository (path relative to its root)."""
    if not guarded(path) or len(data) > MAX_FILE or b"\0" in data[:8192]:
        return []
    text = data.decode("utf-8", "replace")
    out = key_material(where, text)
    p = path.replace("\\", "/").lstrip("/")
    if p.startswith("tools/") and p.endswith(".py"):
        out += redacted_lines(where, text)
    return out


def lint_tree(root, name=None):
    name = os.path.basename(os.path.normpath(root)) if name is None else name
    hits, read = [], 0
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in fc.SKIP_DIRS)
        for n in sorted(names):
            full = os.path.join(folder, n)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if not guarded(rel):
                continue
            try:
                if os.path.getsize(full) > MAX_FILE:
                    continue
                with open(full, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            read += 1
            hits += scan_file(f"{name}/{rel}", rel, data)
    return hits, read


def lint_archive(name, stream, limit=fc.MAX_ARCHIVE):
    hits, files, read = [], 0, 0
    with tarfile.open(fileobj=fc._Capped(stream, limit), mode="r|gz") as tar:
        for member in tar:
            if not member.isfile() or "/" not in member.name:
                continue
            files += 1
            path = member.name.split("/", 1)[1]
            if not guarded(path) or member.size > MAX_FILE:
                continue
            f = tar.extractfile(member)
            read += 1
            hits += scan_file(f"{name}/{path}", path, f.read() if f else b"")
    return hits, files, read


def lint_org(org, token=None, get=None, archive=None):
    """(hits, unread, {repo: [files in its archive, guarded files read]}) over the agent repositories in the listing."""
    archive = archive or fc.open_archive
    repos, _archived, why = sh.read_org(org, token, get)
    if why:
        return [], [why], {}
    agents = [(repo, branch) for repo, branch in repos if AGENT_REPO.match(repo.split("/", 1)[-1])]
    if not agents:
        return [], [f"{org} listing has no hivepunk-* or agent-* repository: 0 is not clean"], {}
    hits, unread, counts = [], [], {}
    for repo, branch in agents:
        try:
            with archive(repo, branch, token) as stream:
                found, files, read = lint_archive(repo, stream)
            hits += found
            counts[repo] = [files, read]
            if not files:
                unread.append(f"{repo}@{branch} archive (no file in it)")
        except urllib.error.HTTPError as error:
            unread.append(f"{repo}@{branch} archive (HTTP {error.code})")
        except (OSError, ValueError, tarfile.TarError) as error:
            why = "certificate did not verify" if fc.cert_failed(error) else f"{type(error).__name__}: {str(error)[:120]}"
            unread.append(f"{repo}@{branch} archive ({why})")
    return hits, unread, counts


def report(hits, unread, label, counts=None):
    out = {"findings": [f"{w} {g}" for w, g in hits], "unread": unread}
    if counts is not None:
        out["filesReadPerRepo"] = {repo: {"inArchive": c[0], "guardedRead": c[1]} for repo, c in sorted(counts.items())}
    print(json.dumps(out, indent=2))
    for w, g in hits:
        print(f"{g}: {w}", file=sys.stderr)
    for line in unread:
        print(f"STOP empty_security_setting: {line}: could not be read", file=sys.stderr)
    print(f"guards 403 405 committed_code {label}: {len(hits)} findings, {len(unread)} unread", file=sys.stderr)
    return 2 if unread else 1 if hits else 0


def self_test(folder=FIXTURES):
    """Each case under fixtures/committed-code/<case>/ is one agent repository's tree, with want.json listing the
    findings it must give exactly ("path:line guard"). 864's db93933 and 01ef88b (c7156c8's tree) must fail, its fixed
    410cfdd must pass, a committed sample key and keybox must fail, a key made inside the test must pass."""
    cases = sorted(d for d in os.listdir(folder) if os.path.isdir(os.path.join(folder, d)))
    if not cases:
        print(f"STOP empty_security_setting: {folder}: no case")
        return 2
    bad = 0
    for case in cases:
        root = os.path.join(folder, case)
        with open(os.path.join(root, "want.json")) as f:
            want = sorted(json.load(f)["findings"])
        hits, _ = lint_tree(os.path.join(root, "tree"), name="")
        got = sorted(f"{w.lstrip('/')} {g}" for w, g in hits)
        ok = got == want
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case}: {len(got)} findings" + ("" if ok else f"\n  got  {got}\n  want {want}"))
    # The archive reader gives the same findings as the folder reader.
    root = os.path.join(folder, cases[0], "tree")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(root, arcname="o-r-abc123")
    buf.seek(0)
    arch, _, _ = lint_archive("o/r", buf)
    tree, _ = lint_tree(root, name="o/r")
    same = sorted(arch) == sorted(tree)
    print(f"{'ok  ' if same else 'FAIL'} the archive reader matches the folder reader ({len(arch)} findings)")
    # This file is clean: its own patterns are split so that it does not match itself.
    with open(os.path.abspath(__file__), "rb") as f:
        own = scan_file("committed_code.py", "tools/committed_code.py", f.read())
    print(f"{'ok  ' if not own else 'FAIL'} this file is clean ({own})")
    print(f"committed code self-test: {len(cases) + 2 - bad - (not same) - bool(own)} of {len(cases) + 2} passed")
    return 1 if bad or not same or own else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) >= 2 and argv[0] == "--lint":
        hits, unread = [], []
        for root in argv[1:]:
            if not os.path.isdir(root):
                unread.append(f"{root} (not a folder)")
                continue
            found, read = lint_tree(root)
            hits += found
        return report(hits, unread, "lint")
    if len(argv) == 2 and argv[0] == "--org":
        hits, unread, counts = lint_org(argv[1], os.environ.get("GH_TOKEN"))
        return report(hits, unread, f"org {argv[1]} ({len(counts)} agent repositories)", counts)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
