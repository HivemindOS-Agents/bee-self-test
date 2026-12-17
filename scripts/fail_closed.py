#!/usr/bin/env python3
"""Row 135 (30 Nov 2026 update, section 81.1): no check ever fails open. Guard 320: TLS verification is never off.

nanobot 0.1.4 to 0.4.0 (GHSA-mxwj-93g9-cc5r, 26 Nov 2026) caught CERTIFICATE_VERIFY_FAILED and sent the same
authenticated request again with verification off, so a bad certificate was enough to take its bearer token. This
lints for the lines that turn verification off, anywhere outside test fixtures:

  Python   verify set to False, ssl's no-verification mode, check_hostname set to False, ssl's unverified context
  Node     rejectUnauthorized set to false, NODE_TLS_REJECT_UNAUTHORIZED set to 0 (as code, env or YAML)
  shell    curl's insecure flag, GIT_SSL_NO_VERIFY set to 1 or true, git's http.sslVerify set to false

and holds the one test this repository's own HTTP helpers share (cert_failed below): a certificate that does not verify
is a hard failure, never retried, and never retried weaker (tests/test_fail_closed.py points every helper at a
certificate failure and counts the requests).

    python3 scripts/fail_closed.py --self-test
    python3 scripts/fail_closed.py --lint DIR...    # a checkout: every code or config file outside test fixtures
    python3 scripts/fail_closed.py --org ORG        # every public, unarchived repository in ORG's own listing: its
                                                    # default branch read as one archive through the GitHub API,
                                                    # read-only, text files of at most 1 MB, nothing run

Test fixtures are skipped: a path with a folder named test, tests, __tests__, fixtures, fixture, __fixtures__ or
testdata, and files named test_*.py, *_test.py, conftest.py, *.test.* or *.spec.*. Markdown and other prose is not
read (a note may say what never to do). GH_TOKEN, when set, is sent to api.github.com only (its rate limit), never to
the archive host it redirects to; every repository read is public.

Exit 0: no TLS-off line. 1: one or more, each named repo/path:line. 2: something could not be read (never a pass).
"""
import json
import os
import re
import ssl
import sys
import tarfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import security_hygiene as sh  # noqa: E402  (the org listing, one copy)

UA = "HivemindOS-fail-closed/0.1 (read-only; https://hivemindos.app)"
# Each pattern is written so this file does not match itself.
TLS_OFF = (
    ("verify_false", re.compile(r"\bverify\s*=\s*False\b")),
    ("cert_none", re.compile(r"\bCERT_" r"NONE\b")),
    ("check_hostname_false", re.compile(r"\bcheck_hostname\s*=\s*False\b")),
    ("unverified_context", re.compile(r"\b_create_unverified_" r"context\b")),
    ("reject_unauthorized_false", re.compile(r"\brejectUnauthorized[\"']?\s*[:=]\s*false\b")),
    ("node_tls_reject_unauthorized_0", re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[:=]\s*[\"']?0(?![\d.])")),
    ("curl_insecure", re.compile(r"\bcurl\b[^\n]*\s--insecure\b")),
    ("git_ssl_no_verify", re.compile(r"\bGIT_SSL_NO_VERIFY[\"']?\s*[:=]\s*[\"']?(?:1|true)\b", re.I)),
    ("git_ssl_verify_false", re.compile(r"\bhttp\.sslVerify[\"']?\s*[:= ]\s*[\"']?false\b", re.I)),
)
CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts", ".sh", ".bash", ".zsh", ".yml",
            ".yaml", ".json", ".toml", ".cfg", ".ini", ".conf", ".env", ".rb", ".go", ".rs", ".java", ".kt", ".php")
CODE_NAMES = ("Dockerfile", "Makefile", "Procfile", ".npmrc", ".gitconfig")
TEST_DIRS = {"test", "tests", "__tests__", "fixtures", "fixture", "__fixtures__", "testdata"}
TEST_FILE = re.compile(r"^(test_.+\.py|.+_test\.(py|go)|conftest\.py|.+\.(test|spec)\.[A-Za-z]+)$")
SKIP_DIRS = {".git", "node_modules"}
MAX_FILE = 1024 * 1024
MAX_ARCHIVE = 300 * 1024 * 1024


def cert_failed(error):
    """True when a request failed because the server's certificate did not verify. Every HTTP helper here stops on it:
    no second request, and never one with verification off (row 135, guard 320)."""
    reason = getattr(error, "reason", None)
    return isinstance(error, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLCertVerificationError)


def retry_public_read(read):
    """Idempotent launch checks only. A certificate failure or invalid response is final."""
    for attempt in range(3):
        try:
            return read()
        except urllib.error.HTTPError as error:
            if attempt == 2 or error.code not in (408, 429, 500, 502, 503, 504):
                raise
        except (TimeoutError, urllib.error.URLError) as error:
            if attempt == 2 or not isinstance(getattr(error, "reason", error), TimeoutError):
                raise
        time.sleep(2 ** attempt)


def is_fixture(path):
    parts = path.replace("\\", "/").split("/")
    return any(p in TEST_DIRS for p in parts[:-1]) or bool(TEST_FILE.match(parts[-1]))


def wanted(path):
    """A code or config file outside test fixtures."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if any(p in SKIP_DIRS for p in path.replace("\\", "/").split("/")[:-1]) or is_fixture(path):
        return False
    return name.endswith(CODE_EXT) or name in CODE_NAMES or name.startswith(".env")


def scan_text(where, text):
    """[(where:line, pattern name)] for every TLS-off line in one file's text."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        for name, rx in TLS_OFF:
            if rx.search(line):
                out.append((f"{where}:{n}", name))
    return out


def scan_bytes(where, data):
    if len(data) > MAX_FILE or b"\0" in data[:8192]:
        return []
    return scan_text(where, data.decode("utf-8", "replace"))


def lint_tree(root):
    hits = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            path = os.path.join(folder, n)
            rel = os.path.relpath(path, root)
            if not wanted(rel):
                continue
            try:
                if os.path.getsize(path) > MAX_FILE:
                    continue
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            hits += scan_bytes(rel, data)
    return hits


class _Capped:
    """A read-only stream that refuses to give more than `limit` bytes (an archive bigger than that is unread)."""

    def __init__(self, raw, limit):
        self.raw, self.limit, self.seen = raw, limit, 0

    def read(self, n=-1):
        data = self.raw.read(n if n is not None and n >= 0 else 1 << 20)
        self.seen += len(data)
        if self.seen > self.limit:
            raise ValueError(f"archive over {self.limit} bytes")
        return data


def lint_archive(name, stream, limit=MAX_ARCHIVE):
    """A GitHub tarball (gzip, one top folder) read as a stream: no file is written.
    ([(name/path:line, pattern)], files in the archive, code or config files read)."""
    hits, files, read = [], 0, 0
    with tarfile.open(fileobj=_Capped(stream, limit), mode="r|gz") as tar:
        for member in tar:
            if not member.isfile() or "/" not in member.name:
                continue
            files += 1
            path = member.name.split("/", 1)[1]
            if not wanted(path) or member.size > MAX_FILE:
                continue
            f = tar.extractfile(member)
            read += 1
            hits += scan_bytes(f"{name}/{path}", f.read() if f else b"")
    return hits, files, read


def open_archive(repo, ref, token=None):
    """GET /repos/{repo}/tarball/{ref}, one request, no retry. The token rides only the API request: urllib does not
    carry an unredirected header to the archive host the API redirects to."""
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/tarball/{ref}", headers={"User-Agent": UA})
    if token:
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    return urllib.request.urlopen(req, timeout=120)


def lint_org(org, token=None, get=None, archive=None):
    """(hits, unread, archived, {repo: [files in its archive, code or config files read]}) over every public,
    unarchived repository in the org's listing. An archive with no file in it is unread, never clean."""
    archive = archive or open_archive
    repos, archived, why = sh.read_org(org, token, get)
    if why:
        return [], [why], archived, {}
    hits, unread, counts = [], [], {}
    for repo, branch in repos:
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
            why = "certificate did not verify" if cert_failed(error) else f"{type(error).__name__}: {str(error)[:120]}"
            unread.append(f"{repo}@{branch} archive ({why})")
    return hits, unread, archived, counts


def report(hits, unread, label, counts=None):
    out = {"tlsOff": [f"{w} {n}" for w, n in hits], "unread": unread}
    if counts is not None:
        out["filesReadPerRepo"] = {repo: {"inArchive": c[0], "codeOrConfigRead": c[1]} for repo, c in sorted(counts.items())}
    print(json.dumps(out, indent=2))
    for w, n in hits:
        print(f"TLS-off {n}: {w}", file=sys.stderr)
    for line in unread:
        print(f"STOP empty_security_setting: {line}: could not be read", file=sys.stderr)
    print(f"guard 320 fail_closed {label}: {len(hits)} TLS-off lines, {len(unread)} unread", file=sys.stderr)
    return 2 if unread else 1 if hits else 0


def self_test():
    # The TLS-off lines are put together here so that this file itself stays clean.
    v, h, r, e = "verify", "check_hostname", "rejectUnauthorized", "NODE_TLS_REJECT_UNAUTHORIZED"
    cases = [
        ("requests with verification off", scan_text("a.py", f"requests.get(u, {v} = False)\n"), [("a.py:1", "verify_false")]),
        ("ssl context, both halves", len(scan_text("b.py", f"ctx.{h}=False\nctx.verify_mode = ssl.CERT_" "NONE\n")), 2),
        ("node agent option", scan_text("c.js", f"new https.Agent({{ {r}:false }})\n")[0][1], "reject_unauthorized_false"),
        ("a quoted JSON key", len(scan_text("d.json", f'{{"{r}": false}}\n')), 1),
        ("the env variable, YAML and shell", len(scan_text("e.yml", f'{e}: "0"\n{e}=0 node x\n')), 2),
        ("verification on is clean", scan_text("f.py", f"requests.get(u, {v}=True)\n{r}: true\n{e}=1\n"), []),
        ("a fixture path is skipped", (wanted("tests/x.py"), wanted("a/fixtures/b.js"), wanted("pkg/client.test.ts"), wanted("scripts/x.py")), (False, False, False, True)),
        ("prose is not read", (wanted("README.md"), wanted(".env.example"), wanted("Dockerfile")), (False, True, True)),
        ("a cert failure is named", cert_failed(urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))), True),
        ("another network error is not", cert_failed(urllib.error.URLError(ConnectionRefusedError())), False),
        ("this file is clean", lint_tree_file(os.path.abspath(__file__)), []),
    ]
    bad = [f"{name}: got {got!r}, want {want!r}" for name, got, want in cases if got != want]
    for line in bad:
        print("FAIL:", line)
    print(f"fail closed self-test: {len(cases) - len(bad)} of {len(cases)} passed")
    return 1 if bad else 0


def lint_tree_file(path):
    with open(path, "rb") as f:
        return scan_bytes(os.path.basename(path), f.read())


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) >= 2 and argv[0] == "--lint":
        hits, unread = [], []
        for root in argv[1:]:
            if not os.path.isdir(root):
                unread.append(f"{root} (not a folder)")
                continue
            hits += lint_tree(root)
        return report(hits, unread, "lint")
    if len(argv) == 2 and argv[0] == "--org":
        hits, unread, archived, counts = lint_org(argv[1], os.environ.get("GH_TOKEN"))
        for repo in archived:
            print(f"{repo} is archived: not read", file=sys.stderr)
        return report(hits, unread, f"org {argv[1]} ({len(counts)} repositories)", counts)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
