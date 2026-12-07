#!/usr/bin/env python3
"""Install lines inside pinned skills (30 Nov 2026 dev add-on, section 94, row 178, HB-123; guards 393 and 394).

Rule 24 pins and hashes every SKILL.md, but a hash-pinned skill can still say `pip install <a name its tool's author
never published>`: on 29 Nov 2026 elementalsouls/Claude-BugHunter's skills told agents to `pip install graphql-cop`, a
PyPI name the tool's author never owned, quarantined on PyPI the next day (GHSA-7r2g-4cwq-g66g). So every install line
in a skill is checked as a supply chain of its own. This is a positive-match rule, not a banned list: each package an
install line names must

  1. carry a version or commit pin (pip `==`, npm `@<exact version>`, cargo `--version`/`@`, go `@v<version>` or a
     commit, a git URL `@<40-hex commit>`);
  2. resolve on its registry (PyPI, npm, crates.io, the Go module proxy) to a project whose source repository is the
     one scripts/install-sources.json records for it (a package with no recorded source fails);
  3. not be quarantined (PyPI's project status) or yanked (a yanked PyPI release or crate version, an unpublished npm
     version). An npm deprecation is listed as a warning, not a failure.

A registry that cannot be read is a failure, never a pass (fail closed).

What is read (question 160's default, the same rule everywhere):
  - in each agent repository: every SKILL.md, every .md under a skills/ folder, every file under a references/ or
    reference/ folder, and every reference*.md; and the procedure each pinned copy names (a github.com blob link at a
    40-hex commit: the file the agent actually reads as its method) with the references/ folder beside it, read at that
    commit, reported at the agent's file and line and at the line in the procedure;
  - in bee-self-test itself, the same files, and its own helpers and CI: scripts/*.sh (every line), scripts/*.py (an
    argv list only, ["pip", "install", ...]: a string in a .py file is often a test's own fixture text), every line of
    .github/workflows/*.yml and outside/*.yml outside a comment, and outside/seed.json's install and test commands.
    fixtures/ is left out: its cases fail on purpose.
Commands parsed: pip, pip3, python -m pip, uv pip, pipx (install, run, inject), uv tool (install, run), uv add, uvx,
npm (install, i, add, exec), pnpm (add, dlx), yarn (add, dlx), npx, cargo install and go install. A lockfile install
with no package named (`npm ci`, `npm install`, `uv sync --frozen`) names nothing to check. A requirements file (-r)
and a local path are not packages. A shell variable is read from the same file's assignments (each value it can take
is checked); one that cannot be read fails.

  skill_install_check.py --fixtures DIR      the regression cases, no network: DIR/<case>/ holds SKILL.md, the
                                             registry answers it was recorded with (responses.json) and want.json;
                                             graphql-cop must fail (guard 393)
  skill_install_check.py --live-case         one live read: `pip install graphql-cop` must fail against PyPI now
  skill_install_check.py ROOT [--self DIR]   every agent repository ROOT/<repo>/, and bee-self-test at DIR; prints the
                                             JSON report; exit 1 on any failure (guard 394), 2 on a STOP
  skill_install_check.py --annotate REPORT [LABEL]   the report's failing lines as GitHub annotations: each with its
                                             place and its status, "bad line" or "registry unreachable" (row 221,
                                             guard 455), and the warnings as "registry ok"

Upstream procedures (2 Dec 2026 dev update, section 116, row 221, HB-162): a line inside a procedure an agent pins is
someone else's text at a commit (huggingface/skills, BankrBot/skills); nobody here can add a pin to it. So for those
lines only, the host's pin in scripts/install-sources.json ({source, pin, vetted}) stands for the line's own, and the
registry is read at that pin; a name the host has not vetted still fails, as does one whose registry names another
source, or one quarantined or yanked. A placeholder name there (`<side-car>`, `git+…`) installs nothing and is a
warning. Lines in an agent's own files and in this repository still need their own pin.

Guard 413 (1 Dec 2026 dev update, section 102, row 188, HB-129): an install name a README or doc names is checked
against its registry record before anyone runs or recommends it. On 30 Nov npm took @game-node/d.a.t.a-plugin down as
malware (GHSA-g8r8-q4h4-jv3f, MAL-2026-20783: a security holding package, 0.0.1-security, maintainer npm-support) while
game-by-virtuals/game-node's own plugin README still said to install it. A name passes only when its registry record
points back to the repository whose README names it (its source repository), its publisher is a maintainer of that
repository's other packages the same README names (when it names others), and it is not a security holding package,
quarantined, or unpublished. An agent's own docs publish no package, so a name they recommend must point back to the
source repository scripts/install-sources.json records for it (fixtures-only stays the default for what is run).

  skill_install_check.py --readme-fixtures DIR      DIR/<case>/: README.md, repo.txt (owner/name), responses.json and
                                                    want.json; the game-node case must fail (guard 413)
  skill_install_check.py --readme-live-case         the same README line against npm now must fail
  skill_install_check.py --readme FILE --repo O/N   one README, live
  skill_install_check.py --docs ROOT                every agent repository ROOT/<repo>/: each Markdown file under tools/
                                                    or docs/ and its README.md (exit 1 on a failing name, 2 on a STOP)

Zero is not clean (scripts/security_input.py): a ROOT with no repository, or no skill file read at all, stops the run
(STOP empty_security_setting) and prints no report. Only reads text and registry metadata: nothing is installed or run."""
import json, os, pathlib, re, shlex, sys, urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import security_input as si  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
SOURCES_FILE = HERE / "install-sources.json"
SEPARATORS = {"&&", "||", ";", "|", "&", ">", ">>", "2>", "2>&1", ")", "(", "\\", "then", "do", "fi", "done"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
PY_EXACT = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?P<op>===|==|~=|!=|>=|<=|>|<)?(?P<ver>[^;,\s]*)")
GO_VERSION = re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$|^[0-9a-f]{12,40}$")
GITHUB = re.compile(r"github\.com[/:]([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?=[/#@?\s]|$)", re.I)
VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}?")
ASSIGN = re.compile(r"(?:^|[\s;)(])([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s;]+)")

PIP_VALUE_FLAGS = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
                   "-t", "--target", "--prefix", "--root", "--python-version", "--platform", "--abi", "--implementation",
                   "--upgrade-strategy", "--progress-bar", "--log", "--cache-dir", "--src", "--python", "--only-binary",
                   "--no-binary", "--trusted-host", "--cert", "--client-cert", "--proxy", "--retries", "--timeout",
                   "--exists-action", "--global-option", "--config-settings", "-C", "--report", "-p", "--index", "--default-index"}
NPM_VALUE_FLAGS = {"--prefix", "--registry", "--tag", "-w", "--workspace", "--omit", "--include", "--cache", "--userconfig",
                   "--save-prefix", "--filter", "-C", "--dir", "--call", "-c"}
CARGO_VALUE_FLAGS = {"--root", "--index", "--registry", "--target", "--target-dir", "--features", "-F", "--profile", "-j", "--jobs",
                     "--branch", "--path", "--config", "-Z"}


class Unreadable(Exception):
    """A registry that did not give a definite answer: the check fails closed."""


# ---- Registry reads ------------------------------------------------------------------------------------------------

def live_fetch(url, accept="application/json"):
    """(status, parsed JSON or None). 404 and 410 are answers; anything else that is not a 200 is unreadable."""
    request = urllib.request.Request(url, headers={"user-agent": "bee-self-test-skill-install-check", "accept": accept})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            body = answer.read(64_000_000)
            return answer.status, (json.loads(body) if body.strip() else None)
    except urllib.error.HTTPError as error:
        if error.code in (404, 410):
            return error.code, None
        raise Unreadable(f"{url} answered {error.code}")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        raise Unreadable(f"{url} could not be read ({type(error).__name__})")


def live_text(url):
    """A pinned file's text, or None when it is not there (404); anything else unreadable is raised."""
    headers = {"user-agent": "bee-self-test-skill-install-check"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        headers["authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as answer:
            return answer.read(2_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise Unreadable(f"{url} answered {error.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise Unreadable(f"{url} could not be read ({type(error).__name__})")


def recorded_fetch(recording):
    """A reader that answers only from a recording ({url: {"status": n, "body": json}}): a URL not in it is unreadable."""
    def fetch(url, accept="application/json"):
        if url not in recording:
            raise Unreadable(f"{url} is not in the recording")
        r = recording[url]
        return int(r.get("status", 200)), r.get("body")
    return fetch


def pypi_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def repos_in(*values):
    """Every github.com/<owner>/<repo> a registry's metadata names, lower case."""
    found = set()
    for value in values:
        if isinstance(value, dict):
            found |= repos_in(*value.values())
        elif isinstance(value, (list, tuple)):
            found |= repos_in(*value)
        elif isinstance(value, str):
            text = value
            if re.fullmatch(r"(?:github:)?[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}", text):
                text = "github.com/" + text.split(":", 1)[-1]
            for owner, repo in GITHUB.findall(text):
                found.add(f"{owner}/{repo}".lower())
    return found


def check_pypi(name, version, fetch):
    """Problems with a PyPI package (and its pinned version), and the source repositories its metadata names."""
    problems, key = [], pypi_name(name)
    status, simple = fetch(f"https://pypi.org/simple/{key}/", "application/vnd.pypi.simple.v1+json")
    if status != 200 or not isinstance(simple, dict):
        return [f"{name}: not on PyPI (simple API answered {status})"], set()
    project = (simple.get("project-status") or {}).get("status") or "active"
    if project != "active":
        problems.append(f"{name}: PyPI project status is {project}")
    url = f"https://pypi.org/pypi/{key}/{version}/json" if version else f"https://pypi.org/pypi/{key}/json"
    status, meta = fetch(url)
    if status != 200 or not isinstance(meta, dict):
        problems.append(f"{name}: {'version ' + version + ' is' if version else 'the project is'} not on PyPI ({status})")
        return problems, set()
    info = meta.get("info") or {}
    files = meta.get("urls") or []
    if version and (info.get("yanked") or (files and all(f.get("yanked") for f in files))):
        problems.append(f"{name}=={version}: yanked on PyPI")
    return problems, repos_in(info.get("project_urls") or {}, info.get("home_page") or "", info.get("download_url") or "")


def check_npm(name, version, fetch):
    problems, warnings = [], []
    status, meta = fetch("https://registry.npmjs.org/" + name.replace("/", "%2f"))
    if status != 200 or not isinstance(meta, dict):
        return [f"{name}: not on npm ({status})"], [], set()
    versions = meta.get("versions") or {}
    one = versions.get(version) if version else versions.get((meta.get("dist-tags") or {}).get("latest") or "")
    if version and one is None:
        unpublished = version in ((meta.get("time") or {}).keys())
        problems.append(f"{name}@{version}: {'unpublished' if unpublished else 'not a published version'} on npm")
    if isinstance(one, dict) and one.get("deprecated"):
        warnings.append(f"{name}@{version or 'latest'}: deprecated on npm ({str(one['deprecated'])[:80]})")
    return problems, warnings, repos_in((one or {}).get("repository") or "", meta.get("repository") or "", (one or {}).get("homepage") or "")


def check_crate(name, version, fetch):
    status, meta = fetch(f"https://crates.io/api/v1/crates/{name}")
    if status != 200 or not isinstance(meta, dict):
        return [f"{name}: not on crates.io ({status})"], set()
    problems = []
    crate = meta.get("crate") or {}
    if version:
        one = next((v for v in meta.get("versions") or [] if v.get("num") == version.lstrip("=")), None)
        if one is None:
            problems.append(f"{name} {version}: not a published version on crates.io")
        elif one.get("yanked"):
            problems.append(f"{name} {version}: yanked on crates.io")
    return problems, repos_in(crate.get("repository") or "", crate.get("homepage") or "")


def go_escape(module):
    return "".join("!" + c.lower() if c.isupper() else c for c in module)


def check_go(module, version, fetch):
    problems = []
    if version:
        status, _ = fetch(f"https://proxy.golang.org/{go_escape(module)}/@v/{go_escape(version)}.info")
        if status != 200:
            problems.append(f"{module}@{version}: not served by the Go module proxy ({status})")
    return problems, repos_in("https://" + module)


# ---- Parsing install lines ---------------------------------------------------------------------------------------

def tokens_of(text):
    text = text.replace("`", " ")
    try:
        parts = shlex.split(text, comments=False, posix=True)
    except ValueError:
        parts = text.split()
    out = []
    for p in parts:
        # A separator glued to a word ("x;" or "x&&") ends the command after that word.
        m = re.match(r"^(.*?)(&&|\|\||;|\|)$", p)
        if m and m.group(1):
            out += [m.group(1), m.group(2)]
        else:
            out.append(p)
    return out


def _args(tokens, start, value_flags):
    """The package arguments from tokens[start:] up to a separator: flags and their values left out. Prose punctuation
    ends the list after the word that carries it."""
    got, i = [], start
    while i < len(tokens):
        t = tokens[i]
        if t in SEPARATORS or t.startswith("#"):
            break
        if t.startswith("-"):
            name = t.split("=", 1)[0]
            if name in value_flags and "=" not in t:
                if name in ("-e", "--editable"):
                    pass
                i += 1
            i += 1
            continue
        stop = bool(re.search(r"[,.:)]$", t)) and not re.search(r"\d$|\.git$", t.rstrip(",.:)"))
        got.append(t.rstrip(",.:)") if stop else t)
        if stop:
            break
        i += 1
    return got


def installs_in(tokens):
    """[(manager, package spec)] for every install command in a token list. `manager`: pypi, npm, cargo or go."""
    out, i, low = [], 0, [t.lower() for t in tokens]
    while i < len(tokens):
        t = low[i].rsplit("/", 1)[-1]
        nxt = low[i + 1] if i + 1 < len(low) else ""
        if re.fullmatch(r"python(?:3(?:\.\d+)?)?", t) and nxt == "-m" and i + 2 < len(low) and low[i + 2] == "pip":
            t, i = "pip", i + 2
            nxt = low[i + 1] if i + 1 < len(low) else ""
        if t == "uv" and nxt == "pip":
            t, i = "pip", i + 1
            nxt = low[i + 1] if i + 1 < len(low) else ""
        if re.fullmatch(r"pip(?:3(?:\.\d+)?)?", t):
            j = i + 1
            while j < len(low) and low[j].startswith("-"):
                j += 1
            if j < len(low) and low[j] == "install":
                for spec in _args(tokens, j + 1, PIP_VALUE_FLAGS | {"-e", "--editable"}):
                    out.append(("pypi", spec))
                # An editable VCS install (-e git+...) is a source install: kept too.
                for k in range(j + 1, len(tokens) - 1):
                    if low[k] in ("-e", "--editable") and "git+" in low[k + 1]:
                        out.append(("pypi", tokens[k + 1]))
                i = j
        elif t == "pipx" and nxt in ("install", "run", "inject"):
            args = _args(tokens, i + 2, PIP_VALUE_FLAGS | {"--spec", "--pip-args", "--suffix"})
            spec = next((tokens[k + 1] for k in range(i + 2, len(tokens) - 1) if low[k] == "--spec"), None)
            pkgs = [spec] if spec else (args[:1] if nxt == "run" else args[1:] if nxt == "inject" else args)
            out += [("pypi", p) for p in pkgs]
        elif t == "uv" and nxt in ("tool", "add"):
            if nxt == "add":
                out += [("pypi", p) for p in _args(tokens, i + 2, PIP_VALUE_FLAGS | {"--group", "--optional", "--package"})]
            elif i + 2 < len(low) and low[i + 2] in ("install", "run"):
                frm = next((tokens[k + 1] for k in range(i + 3, len(tokens) - 1) if low[k] == "--from"), None)
                args = _args(tokens, i + 3, PIP_VALUE_FLAGS | {"--from", "--with"})
                out += [("pypi", p) for p in ([frm] if frm else args[:1])]
        elif t == "uvx":
            frm = next((tokens[k + 1] for k in range(i + 1, len(tokens) - 1) if low[k] == "--from"), None)
            args = _args(tokens, i + 1, PIP_VALUE_FLAGS | {"--from", "--with"})
            out += [("pypi", p) for p in ([frm] if frm else args[:1])]
        elif t == "npm" and nxt in ("install", "i", "in", "add", "isntall"):
            out += [("npm", p) for p in _args(tokens, i + 2, NPM_VALUE_FLAGS)]
        elif t == "npm" and nxt == "exec":
            pkg = next((tokens[k + 1] for k in range(i + 2, len(tokens) - 1) if low[k] in ("--package", "-p")), None)
            out += [("npm", pkg)] if pkg else [("npm", p) for p in _args(tokens, i + 2, NPM_VALUE_FLAGS)[:1]]
        elif t in ("pnpm", "yarn") and nxt in ("add", "dlx"):
            args = _args(tokens, i + 2, NPM_VALUE_FLAGS)
            out += [("npm", p) for p in (args[:1] if nxt == "dlx" else args)]
        elif t == "npx":
            pkg = next((tokens[k + 1] for k in range(i + 1, len(tokens) - 1) if low[k] in ("--package", "-p")), None)
            out += [("npm", pkg)] if pkg else [("npm", p) for p in _args(tokens, i + 1, NPM_VALUE_FLAGS)[:1]]
        elif t == "cargo" and nxt == "install":
            version = next((tokens[k + 1] for k in range(i + 2, len(tokens) - 1) if low[k] in ("--version", "--vers")), None)
            git = next((tokens[k + 1] for k in range(i + 2, len(tokens) - 1) if low[k] == "--git"), None)
            rev = next((tokens[k + 1] for k in range(i + 2, len(tokens) - 1) if low[k] in ("--rev", "--tag")), None)
            if git:
                out.append(("git", f"{git}@{rev}" if rev else git))
            else:
                for crate in _args(tokens, i + 2, CARGO_VALUE_FLAGS | {"--version", "--vers", "--git", "--rev", "--tag"}):
                    out.append(("cargo", f"{crate}@{version}" if version and "@" not in crate else crate))
        elif t == "go" and nxt == "install":
            out += [("go", p) for p in _args(tokens, i + 2, {"-tags", "-ldflags", "-gcflags", "-o", "-modfile", "-C"})]
        i += 1
    return [(m, p) for m, p in out if p]


def py_command_lines(text):
    """[(line number, command text)] for each string in a .py file that names an install, and each argv list
    (["pip", "install", ...]) joined. Strings inside a function whose name says it is a test or a fixture
    (self_test, fixtures, test_*) are that test's own text, never a command this repository runs."""
    import ast
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [(n, l) for n, l in enumerate(text.splitlines(), 1)]
    skip = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and re.search(r"self_test|fixture|^test_|^_?check_fixtures", node.name):
            skip |= {id(n) for n in ast.walk(node)}
        # A docstring describes and a piece of an f-string is a message: neither runs (8 Dec 2026, P-12: outside_stages.py's
        # "The words after `pip install` ..." docstring and its f"npm install without --offline: {seg!r}" refusal were
        # read as three install lines, and skill-install failed every run from 4 Dec).
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                skip.add(id(first.value))
        if isinstance(node, ast.JoinedStr):
            skip |= {id(n) for n in ast.walk(node)}
    found = []
    for node in ast.walk(tree):
        if id(node) in skip:
            continue
        if isinstance(node, ast.List) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts) and len(node.elts) >= 2:
            items = [e.value for e in node.elts]
            if installs_in(items):
                found.append((node.lineno, " ".join(items)))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and installs_in(tokens_of(node.value)):
            # A docstring describes; it does not run. Only a string that reads as a command line on its own.
            if "\n" in node.value.strip() and len(node.value) > 200:
                continue
            found.append((node.lineno, node.value))
    return sorted(found)


def assignments(text):
    """Every value a shell variable is given in a file (case arms included): {name: [values]}."""
    values = {}
    for m in ASSIGN.finditer(text):
        values.setdefault(m.group(1), [])
        v = m.group(2).strip("\"'")
        if v not in values[m.group(1)] and "$(" not in v:
            values[m.group(1)].append(v)
    return values


def expand(spec, values):
    """Each spelling of a spec with its shell variables filled in; None when a variable cannot be read."""
    names = VAR.findall(spec)
    if not names:
        return [spec]
    out = [spec]
    for name, default in names:
        options = values.get(name) or ([default] if default else [])
        if not options:
            return None
        pattern = re.compile(r"\$\{?" + re.escape(name) + r"(?::-[^}]*)?\}?")
        out = [pattern.sub(lambda _m, v=v: v, s) for s in out for v in options]
    return out


# ---- One package --------------------------------------------------------------------------------------------------

def parse_spec(manager, spec):
    """(ecosystem, name, version or None, kind): kind is "registry", "git", "local" or "url"."""
    s = spec.strip().strip("\"'")
    if re.match(r"^(?:git\+|git://|https?://github\.com/.+\.git)", s) or manager == "git" or re.search(r"\s@\s*git\+", s) or "@git+" in s:
        url = s.split("@", 1)[1].strip() if re.match(r"^[A-Za-z0-9._-]+\s*@\s*git\+", s) else s
        url = url.split("#egg=", 1)[0]
        m = re.search(r"[@#]([0-9a-f]{7,40})$", url)
        return ("git", url, m.group(1) if m else None, "git")
    if re.match(r"^(?:https?|ftp)://", s):
        return (manager, s, None, "url")
    if s.startswith((".", "/", "~", "file:")) or s in ("", "-"):
        return (manager, s, None, "local")
    if manager == "pypi":
        m = PY_EXACT.match(s)
        if not m:
            return ("pypi", s, None, "registry")
        exact = m.group("op") in ("==", "===") and m.group("ver") and "*" not in m.group("ver")
        return ("pypi", m.group("name"), m.group("ver") if exact else None, "registry")
    if manager == "npm":
        if s.startswith(("npm:",)):
            s = s[4:]
        at = s.rfind("@")
        name, version = (s[:at], s[at + 1:]) if at > 0 else (s, None)
        if "/" in name and not name.startswith("@"):
            return ("npm", s, None, "local")
        return ("npm", name, version if version and EXACT_SEMVER.match(version) else None, "registry")
    if manager == "cargo":
        name, _, version = s.partition("@")
        version = version.lstrip("=")
        return ("cargo", name, version if EXACT_SEMVER.match(version or "") else None, "registry")
    if manager == "go":
        module, _, version = s.partition("@")
        return ("go", module, version if GO_VERSION.match(version or "") else None, "registry")
    return (manager, s, None, "registry")


# A name (never a version: `polygraphso@<version>` names polygraphso) that is a template, not a package.
PLACEHOLDER = re.compile(r"[<>…]|\.\.\.|\{[A-Za-z_-]+\}")


def check_package(manager, spec, sources, fetch, pins=None, upstream=False):
    """(problems, warnings) for one package an install line names. `upstream`: the line is inside an upstream procedure
    an agent pins (read at its commit; nobody here can edit it): a missing pin there is met by the host's pin in
    scripts/install-sources.json, and a placeholder (`<side-car>`, `git+…`) installs nothing, so it is a warning. Every
    other rule (a registry that answers, the recorded source repository, not quarantined or yanked) is the same."""
    pins = pins or {}
    eco, name, version, kind = parse_spec(manager, spec)
    if kind == "local":
        return [], []
    if upstream and PLACEHOLDER.search(re.sub(r"^git\+", "", name) if kind == "git" else name):
        return [], [f"{spec}: a placeholder in an upstream procedure: it names no package, so nothing an agent could install as written"]
    if kind == "url":
        return [f"{name}: installed from a download URL, not a pinned registry release"], []
    if kind == "git":
        repos = repos_in(name)
        host_pin = next((pins.get(f"git:{r}") for r in sorted(repos) if pins.get(f"git:{r}")), None) if upstream else None
        pinned = (version and SHA40.match(version)) or (host_pin and SHA40.match(host_pin))
        problems = [] if pinned else [f"{name}: a source install not pinned to a 40-hex commit" + (" (an upstream line, and the host records no pin for it in scripts/install-sources.json)" if upstream else "")]
        if not repos:
            problems.append(f"{name}: a source install from a host other than GitHub cannot be matched to its repository")
        return problems, []
    problems, warnings, found = [], [], set()
    valid = {"pypi": r"[A-Za-z0-9][A-Za-z0-9._-]*", "npm": r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*",
             "cargo": r"[A-Za-z0-9][A-Za-z0-9_-]*", "go": r"[a-z0-9.-]+\.[a-z]{2,}(?:/[A-Za-z0-9._~-]+)+"}.get(eco)
    if valid and not re.fullmatch(valid, name):
        return [f"{spec}: not a package name (a placeholder or a typo): the line installs nothing that can be checked"], []
    key = f"{eco}:{pypi_name(name) if eco == 'pypi' else name}"
    if not version and upstream and pins.get(key):
        # The upstream line names no version; the host's pin is the one an agent may install, so that is what is read.
        version = pins[key] if eco != "go" or GO_VERSION.match(pins[key]) else None
    if not version:
        problems.append(f"{spec}: no version or commit pin" + (" (an upstream line, and the host records no pin for it in scripts/install-sources.json)" if upstream else ""))
    want = sources.get(key)
    try:
        if eco == "pypi":
            more, found = check_pypi(name, version, fetch)
        elif eco == "npm":
            more, warnings, found = check_npm(name, version, fetch)
        elif eco == "cargo":
            more, found = check_crate(name, version, fetch)
        elif eco == "go":
            more, found = check_go(name, version, fetch)
        else:
            more = [f"{spec}: an ecosystem this check does not read"]
    except Unreadable as error:
        more = [f"{name}: its registry could not be read, so it fails closed ({error})"]
    problems += more
    if not want:
        problems.append(f"{name}: no expected source repository recorded for {key} in scripts/install-sources.json")
    elif found and want.lower() not in found:
        problems.append(f"{name}: its registry names source {', '.join(sorted(found))}, not {want}")
    elif not found and not any("not on" in p or "could not be read" in p for p in more):
        problems.append(f"{name}: its registry names no source repository to match {want}")
    return problems, warnings


def markdown_lines(text):
    """[(n, command text)] of a Markdown file: a fenced block's lines whole, and in prose only what is inside
    `code spans` (a prose line with none is read whole), so the words after a command are not taken for packages."""
    out, fenced = [], False
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced or "`" not in line:
            out.append((n, line))
        else:
            out += [(n, span) for span in re.findall(r"`+([^`]+)`+", line)]
    return out


def check_text(text, sources, fetch, lines=None, values=None, pins=None, upstream=False):
    """[(line, command, problems, warnings)] for every install command in a text. `lines`: [(n, text)] to read
    instead of every line (a Markdown file's commands, a .py file's strings). `upstream`, `pins`: see check_package."""
    values = values if values is not None else assignments(text)
    out = []
    for n, line in (lines if lines is not None else enumerate(text.splitlines(), 1)):
        stripped = line.strip()
        if stripped.startswith("#") and not stripped.startswith("#!"):
            continue
        for manager, spec in installs_in(tokens_of(line)):
            spellings = expand(spec, values)
            if spellings is None:
                out.append((n, stripped[:160], [f"{spec}: names a shell variable this check cannot read"], []))
                continue
            for one in spellings:
                problems, warnings = check_package(manager, one, sources, fetch, pins, upstream)
                out.append((n, stripped[:160], problems, warnings))
    return out


# ---- What is read ---------------------------------------------------------------------------------------------------

def is_skill_file(rel):
    parts = rel.parts
    low = [p.lower() for p in parts]
    if low and low[0] == "fixtures":
        return False
    return (parts[-1] == "SKILL.md" or ("skills" in low[:-1] and low[-1].endswith(".md"))
            or any(p in ("references", "reference") for p in low[:-1]) or (low[-1].startswith("reference") and low[-1].endswith(".md")))


def files_of(repo_dir, own=False):
    """[(relative path, kind)] to read in one repository: kind is "skill", "sh", "py", "yml" or "seed"."""
    out = []
    for path in sorted(p for p in repo_dir.rglob("*") if p.is_file() and ".git" not in p.parts):
        rel = path.relative_to(repo_dir)
        if is_skill_file(rel):
            out.append((rel, "skill"))
        elif own and len(rel.parts) == 2 and rel.parts[0] == "scripts" and rel.suffix in (".sh", ".py"):
            out.append((rel, rel.suffix[1:]))
        elif own and ((len(rel.parts) == 3 and rel.parts[:2] == (".github", "workflows")) or (len(rel.parts) == 2 and rel.parts[0] == "outside")) and rel.suffix in (".yml", ".yaml"):
            out.append((rel, "yml"))
        elif own and rel.as_posix() == "outside/seed.json":
            out.append((rel, "seed"))
    return out


def read_file(path, kind, sources, fetch):
    text = path.read_text(encoding="utf-8", errors="replace")
    if kind == "py":
        return check_text(text, sources, fetch, lines=py_command_lines(text))
    if kind == "seed":
        seed = json.loads(text)
        raw = text.splitlines()
        lines = []
        for entry in seed.get("entries", []):
            for key in ("install", "test"):
                cmd = entry.get(key)
                if isinstance(cmd, str):
                    n = next((i for i, l in enumerate(raw, 1) if f'"{key}": {json.dumps(cmd)}' in l), 0)
                    lines.append((n, cmd))
        return check_text(text, sources, fetch, lines=lines, values={})
    if kind == "yml":
        return check_text("\n".join(l for l in text.splitlines() if not l.strip().startswith("#")), sources, fetch,
                          lines=[(n, l) for n, l in enumerate(text.splitlines(), 1)])
    return check_text(text, sources, fetch)


PINNED_PROCEDURE = re.compile(r"https://github\.com/([A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100})/blob/([0-9a-f]{40})/([^\s)\]>`'\"]+\.md)")


def pinned_procedures(text):
    """[(line, owner/repo, commit, path)]: the upstream file an agent's pinned copy names as its procedure. An agent's
    SKILL.md holds the version and the checks; the method it reads, install lines and all, is the file at the pin."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        for m in PINNED_PROCEDURE.finditer(line):
            out.append((n, m.group(1), m.group(2), m.group(3)))
    return out


def git_tree_lister():
    """list_tree(repo, commit) -> every path at that commit, read with git (trees only, no file bodies): no API, so no
    API rate limit. A fetch that fails is unreadable."""
    import subprocess, tempfile
    seen = {}

    def list_tree(repo, commit):
        if (repo, commit) not in seen:
            with tempfile.TemporaryDirectory(prefix="skill-install-") as d:
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": d, "GIT_TERMINAL_PROMPT": "0"}
                steps = [["git", "init", "-q", d], ["git", "-C", d, "fetch", "-q", "--depth", "1", "--filter=blob:none", f"https://github.com/{repo}.git", commit],
                         ["git", "-C", d, "ls-tree", "-r", "--name-only", "FETCH_HEAD"]]
                out = None
                for step in steps:
                    try:
                        out = subprocess.run(step, capture_output=True, text=True, timeout=180, env=env)
                    except subprocess.TimeoutExpired:
                        raise Unreadable(f"{repo}@{commit[:7]}: its tree could not be read in time")
                    if out.returncode != 0:
                        raise Unreadable(f"{repo}@{commit[:7]}: its tree could not be read")
                seen[(repo, commit)] = set(out.stdout.splitlines())
        return seen[(repo, commit)]
    return list_tree


def procedure_files(repo, commit, path, get_text, list_tree=None):
    """{relative path: text} of a pinned procedure: its file, and every .md in the references/ folder beside it."""
    files = {}
    text = get_text(f"https://raw.githubusercontent.com/{repo}/{commit}/{path}")
    if text is None:
        raise Unreadable(f"{repo}@{commit[:7]}/{path} is not at its pin")
    files[path] = text
    folder = path.rsplit("/", 1)[0] if "/" in path else ""
    prefix = f"{folder + '/' if folder else ''}references/"
    for ref in sorted(p for p in (list_tree or git_tree_lister())(repo, commit) if p.startswith(prefix) and p.endswith(".md")):
        body = get_text(f"https://raw.githubusercontent.com/{repo}/{commit}/{ref}")
        if body is None:
            raise Unreadable(f"{repo}@{commit[:7]}/{ref} is in its tree but could not be read")
        files[ref] = body
    return files


def split_sources(data):
    """(sources {ecosystem:name: owner/repo}, pins {ecosystem:name: exact version or 40-hex commit}) from an
    install-sources map. An entry is the source repository, or {source, pin, vetted} (row 221)."""
    entries = {k: v for k, v in data.items() if not k.startswith("_")}
    sources = {k: (v.get("source") if isinstance(v, dict) else v) for k, v in entries.items()}
    pins = {k: v["pin"] for k, v in entries.items() if isinstance(v, dict) and v.get("pin")}
    return sources, pins


def load_sources(path=SOURCES_FILE):
    return split_sources(si.read_json(path, want=dict))[0]


def load_pins(path=SOURCES_FILE):
    return split_sources(si.read_json(path, want=dict))[1]


def scan(root, own_dir=None, fetch=live_fetch, sources=None, get_text=live_text, list_tree=None, pins=None):
    """The report: {files, skills, procedures, commands, packages, failures, warnings}. Raises si.Stop when nothing is
    read. Each pinned procedure an agent's SKILL.md names is read once at its pin and reported at every file naming it."""
    sources = load_sources() if sources is None else sources
    pins = load_pins() if pins is None else pins
    repos = []
    if root is not None:
        if not root.is_dir():
            raise si.Stop(si.EMPTY, root, "the scan root is absent")
        repos = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
        if not repos:
            raise si.Stop(si.EMPTY, root, "the scan root holds no repository")
    targets = [(r.name, r, False) for r in repos] + ([("bee-self-test", own_dir, True)] if own_dir else [])
    report = {"files": 0, "skills": 0, "procedures": 0, "commands": 0, "packages": 0, "failures": [], "warnings": [],
              "repos": [name for name, _, _ in targets]}
    read_once, named_by, reported = {}, {}, set()
    list_tree = list_tree or git_tree_lister()
    for name, directory, own in targets:
        for rel, kind in files_of(directory, own):
            report["files"] += 1
            report["skills"] += kind == "skill"
            seen_lines = set()
            for n, command, problems, warnings in read_file(directory / rel, kind, sources, fetch):
                report["packages"] += 1
                if n not in seen_lines:
                    seen_lines.add(n)
                    report["commands"] += 1
                where = f"{name}:{rel.as_posix()}:{n}"
                report["failures"] += [{"at": where, "command": command, "reason": p} for p in problems]
                report["warnings"] += [{"at": where, "command": command, "reason": w} for w in warnings]
            if kind != "skill" or rel.name != "SKILL.md":
                continue
            for n, repo, commit, path in pinned_procedures((directory / rel).read_text(encoding="utf-8", errors="replace")):
                key = (repo, commit, path)
                if key not in read_once:
                    try:
                        files = procedure_files(repo, commit, path, get_text, list_tree)
                        read_once[key] = [(f, row) for f, text in files.items()
                                          for row in check_text(text, sources, fetch, lines=markdown_lines(text), pins=pins, upstream=True)]
                        report["procedures"] += 1
                    except Unreadable as error:
                        read_once[key] = [(path, (0, "", [f"the pinned procedure could not be read, so it fails closed ({error})"], []))]
                # A procedure's line is one finding, however many agents' copies name it: each copy is listed beside it.
                # Every package on the line is checked (before 2 Dec 2026 only the first package of a line was reported:
                # `pip install --upgrade pip boto3 awscli` said nothing of boto3 or awscli).
                nth = {}
                for f, (m, command, problems, warnings) in read_once[key]:
                    where = f"{repo}@{commit[:7]}/{f}:{m}"
                    named_by.setdefault(where, [])
                    nth[where] = nth.get(where, -1) + 1
                    if (where, nth[where]) not in reported:
                        reported.add((where, nth[where]))
                        report["packages"] += 1
                        report["failures"] += [{"at": where, "named_by": named_by[where], "command": command, "reason": p} for p in problems]
                        report["warnings"] += [{"at": where, "named_by": named_by[where], "command": command, "reason": w} for w in warnings]
                    copy = f"{name}:{rel.as_posix()}:{n}"
                    if copy not in named_by[where]:
                        named_by[where].append(copy)
    if root is not None and report["skills"] == 0:
        raise si.Stop(si.EMPTY, root, "no SKILL.md or reference file was read in any repository: 0 files is not clean")
    return report


# ---- Guard 413: install names in a README, against the repository that names them ----------------------------------

HOLDING_DESCRIPTION = re.compile(r"\bsecurity holding package\b", re.I)


def npm_record(name, version, fetch):
    """(problems, source repositories, publisher, maintainers) of one npm package at its pin or its latest version."""
    status, meta = fetch("https://registry.npmjs.org/" + name.replace("/", "%2f"))
    if status != 200 or not isinstance(meta, dict):
        return [f"{name}: not on npm ({status})"], set(), None, set()
    latest = (meta.get("dist-tags") or {}).get("latest") or ""
    want = version or latest
    one = (meta.get("versions") or {}).get(want)
    maintainers = {m.get("name") for m in meta.get("maintainers") or [] if isinstance(m, dict) and m.get("name")}
    problems = []
    holder = (HOLDING_DESCRIPTION.search(str(meta.get("description") or "")) or latest.endswith("-security")
              or "npm/security-holder" in json.dumps(meta.get("repository") or "") or maintainers == {"npm-support"})
    if holder:
        problems.append(f"{name}: a security holding package on npm ({latest or 'no version'}, maintainer "
                        f"{', '.join(sorted(maintainers)) or 'none'}): npm took the name down, so the install is refused")
    if one is None:
        problems.append(f"{name}@{want or '?'}: not a published version on npm")
    publisher = ((one or {}).get("_npmUser") or {}).get("name") if isinstance(one, dict) else None
    found = set() if holder else repos_in((one or {}).get("repository") or "", meta.get("repository") or "")
    return problems, found, publisher, maintainers


def readme_rows(text, repo, fetch):
    """[{line, command, name, problems, publisher, maintainers, npm}] for every install a README names, read against
    `repo` (owner/name, the repository whose README it is; or a function of (ecosystem, name) giving the repository a
    name must point back to, None for none). No pin is asked of another project's README: the record is what is
    checked."""
    repo_of = repo if callable(repo) else (lambda _eco, _name, r=(repo or "").strip().lower(): r)
    rows = []
    for n, line in markdown_lines(text):
        for manager, spec in installs_in(tokens_of(line)):
            eco, name, version, kind = parse_spec(manager, spec)
            if kind == "local":
                continue
            repo = (repo_of(eco, name) or "").lower()
            row = {"line": n, "command": line.strip()[:160], "name": name, "problems": [], "publisher": None, "maintainers": set(), "npm": False}
            if not repo:
                row["problems"].append(f"{name}: no source repository recorded for {eco}:{pypi_name(name) if eco == 'pypi' else name} in scripts/install-sources.json")
                rows.append(row)
                continue
            if kind == "url":
                row["problems"].append(f"{name}: an install from a download URL has no registry record to check")
            elif kind == "git":
                found = repos_in(name)
                if repo not in found:
                    row["problems"].append(f"{name}: a source install from {', '.join(sorted(found)) or 'another host'}, not {repo}")
            else:
                found = set()
                try:
                    if eco == "npm":
                        more, found, row["publisher"], row["maintainers"] = npm_record(name, version, fetch)
                        row["npm"] = True
                    elif eco == "pypi":
                        more, found = check_pypi(name, version, fetch)
                    elif eco == "cargo":
                        more, found = check_crate(name, version, fetch)
                    elif eco == "go":
                        more, found = check_go(name, version, fetch)
                    else:
                        more = [f"{spec}: an ecosystem this check does not read"]
                except Unreadable as error:
                    more = [f"{name}: its registry could not be read, so it fails closed ({error})"]
                row["problems"] += more
                if not more and not found:
                    row["problems"].append(f"{name}: its registry record names no source repository: no provenance back to {repo}")
                elif found and repo not in found:
                    row["problems"].append(f"{name}: its registry names source {', '.join(sorted(found))}, not {repo}: no provenance back to the repository whose README names it")
            rows.append(row)
    # The publisher: one of the maintainers of the repository's other packages this README names, when it names others.
    good = [r for r in rows if r["npm"] and not r["problems"]]
    for r in good:
        others = [o for o in good if o is not r and o["name"] != r["name"]]
        if not others or not r["publisher"]:
            continue
        allowed = set().union(*[o["maintainers"] | ({o["publisher"]} if o["publisher"] else set()) for o in others])
        if r["publisher"] not in allowed:
            r["problems"].append(f"{r['name']}: published by {r['publisher']}, not by a maintainer of the repository's other packages ({', '.join(sorted(allowed))[:120]})")
    return rows


def readme_fixtures(folder):
    """Guard 413's cases: each README.md read against repo.txt with the recorded registry answers; want.json says
    whether it fails and what a failure must say."""
    bad, cases = 0, sorted(p for p in folder.iterdir() if p.is_dir())
    if not cases:
        raise si.Stop(si.EMPTY, folder, "no regression case")
    for case in cases:
        want = si.read_json(case / "want.json", want=dict)
        recording = si.read_json(case / "responses.json", want=dict) if (case / "responses.json").exists() else {}
        rows = readme_rows(si.read_text(case / "README.md"), si.read_text(case / "repo.txt").strip(), recorded_fetch(recording))
        problems = [p for r in rows for p in r["problems"]]
        ok = bool(rows) and bool(problems) == want["fails"] and all(x in " | ".join(problems) for x in want.get("reasons", []))
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}: {'fails' if problems else 'passes'}" + (f" ({'; '.join(problems)})" if problems else ""))
    return 1 if bad else 0


def readme_live_fixture():
    """Guard 413 against npm now: the official game-node plugin README's install line must fail. The line is this
    case's own text, never a command this repository runs (py_command_lines leaves a fixture function's strings out)."""
    rows = readme_rows("```bash\nnpm install @game-node/d.a.t.a-plugin\n```\n", "game-by-virtuals/game-node", live_fetch)
    problems = [p for r in rows for p in r["problems"]]
    print("\n".join(problems) or "PASSED (wrong)")
    return 0 if problems else 1


def docs_files(repo_dir):
    """An agent repository's docs: its README.md, and every Markdown file under tools/ or docs/."""
    out = []
    for path in sorted(p for p in repo_dir.rglob("*.md") if p.is_file() and ".git" not in p.parts):
        rel = path.relative_to(repo_dir)
        if rel.as_posix() == "README.md" or (rel.parts and rel.parts[0] in ("tools", "docs")):
            out.append(rel)
    return out


def docs_scan(root, fetch=live_fetch, sources=None):
    """Every install line in the agents' own docs. An agent's repository publishes no package, so a name it names must
    point back to the source repository scripts/install-sources.json records for it (read from the registry page and
    the repository before it is added: the same positive match as guard 394), and pass the holding, quarantine and
    publisher checks; a name with no recorded source fails."""
    sources = load_sources() if sources is None else sources
    repo_of = lambda eco, name: sources.get(f"{eco}:{pypi_name(name) if eco == 'pypi' else name}")
    if not root.is_dir():
        raise si.Stop(si.EMPTY, root, "the scan root is absent")
    repos = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
    if not repos:
        raise si.Stop(si.EMPTY, root, "the scan root holds no repository")
    report = {"repos": [r.name for r in repos], "files": 0, "commands": 0, "failures": []}
    for directory in repos:
        for rel in docs_files(directory):
            report["files"] += 1
            for row in readme_rows((directory / rel).read_text(encoding="utf-8", errors="replace"), repo_of, fetch):
                report["commands"] += 1
                report["failures"] += [{"at": f"{directory.name}:{rel.as_posix()}:{row['line']}", "command": row["command"], "reason": p} for p in row["problems"]]
    if report["files"] == 0:
        raise si.Stop(si.EMPTY, root, "no README or doc was read in any repository: 0 files is not clean")
    return report


# ---- Row 221: the failing line and its registry status, as public annotations ----------------------------------------

UNREACHABLE = re.compile(r"could not be read|fails closed|is not in the recording|answered (?:5\d\d|429)|could not be cloned", re.I)
ANNOTATION_LINES = 7  # GitHub keeps 10 error annotations a step: the summary, these lines, and the step shell's own


def line_status(reasons):
    """"unreachable" when any reason is a registry or a pinned file that did not answer (it fails closed, and the line
    itself may be fine), else "bad line" (the registry answered, and the line breaks the rule)."""
    return "unreachable" if any(UNREACHABLE.search(r) for r in reasons) else "bad line"


def annotations(report, label="skill-install"):
    """GitHub workflow commands for a report (scan or --docs): a summary that splits "registry unreachable" from "bad
    line", one error a failing line (its place, its status, its command and reasons), and each warning as "registry ok".
    Guard 455: every failed run's annotations hold a line and a status."""
    def clean(text):
        return re.sub(r"[\r\n]+", " ", str(text)).replace("%", "%25").replace("::", ": :")[:900]
    by_line = {}
    for f in report.get("failures") or []:
        by_line.setdefault(f.get("at") or "?", {"command": f.get("command") or "", "reasons": []})["reasons"].append(f.get("reason") or "")
    out = []
    if by_line:
        status = {at: line_status(v["reasons"]) for at, v in by_line.items()}
        unreachable = sum(1 for v in status.values() if v == "unreachable")
        first = next(iter(by_line))
        more = f" (of {report['failures_total']} failures; the record keeps {report.get('failures_shown')})" if report.get("failures_total") else ""
        out.append(f"::error title={label}: {len(by_line)} failing lines::{len(by_line) - unreachable} bad line, {unreachable} registry unreachable{more}. "
                   f"First: line {clean(first)}: {status[first]}. Every line is in the step log and in results/skill-install.json.")
        for at, v in list(by_line.items())[:ANNOTATION_LINES]:
            out.append(f"::error title={label} line, registry {status[at]}::line {clean(at)}: {status[at]}: `{clean(v['command'])}`: {clean('; '.join(v['reasons']))}")
    for w in (report.get("warnings") or [])[:5]:
        out.append(f"::warning title={label} line, registry ok::line {clean(w.get('at'))}: registry ok: {clean(w.get('reason'))}")
    return out


# ---- Regression cases -----------------------------------------------------------------------------------------------

def fixtures(folder):
    """Each case: SKILL.md, responses.json (the registry answers, recorded) and want.json {"fails": bool, "reason": text
    a failure must contain}. No network: a URL the recording lacks is unreadable, which fails closed."""
    bad, cases = 0, sorted(p for p in folder.iterdir() if p.is_dir())
    if not cases:
        raise si.Stop(si.EMPTY, folder, "no regression case")
    for case in cases:
        want = si.read_json(case / "want.json", want=dict)
        recording = si.read_json(case / "responses.json", want=dict) if (case / "responses.json").exists() else {}
        sources, pins = split_sources(si.read_json(case / "sources.json", want=dict) if (case / "sources.json").exists() else si.read_json(SOURCES_FILE, want=dict))
        # case.json {"upstream": true}: the SKILL.md stands for an upstream procedure an agent pins (row 221).
        upstream = bool((si.read_json(case / "case.json", want=dict) if (case / "case.json").exists() else {}).get("upstream"))
        text = si.read_text(case / "SKILL.md")
        rows = check_text(text, sources, recorded_fetch(recording), lines=markdown_lines(text), pins=pins, upstream=upstream)
        problems = [p for _, _, ps, _ in rows for p in ps]
        ok = bool(rows) and bool(problems) == want["fails"] and all(r in " | ".join(problems) for r in want.get("reasons", []))
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}: {'fails' if problems else 'passes'}" + (f" ({'; '.join(problems)})" if problems else ""))
    # A registry that does not answer fails closed, never passes.
    rows = check_text("pip install pyyaml==6.0.2", {"pypi:pyyaml": "yaml/pyyaml"}, recorded_fetch({}))
    closed = any("could not be read" in p for _, _, ps, _ in rows for p in ps)
    print(f"{'ok  ' if closed else 'FAIL'} an unreadable registry fails closed")
    # Prose and lockfile installs: nothing named, nothing to check; a requirements file and a local path are not packages.
    quiet = [installs_in(tokens_of(t)) for t in ("Run `npm ci` then `uv sync --frozen`.", "pip install -r requirements.txt", "pip install -e .", "npm install")]
    print(f"{'ok  ' if not any(quiet) else 'FAIL'} lockfile installs, -r and local paths name no package")
    # A .py file's docstring and an f-string message name no command (P-12, 8 Dec 2026); its argv list and a plain string
    # that reads as a command line still do.
    py = ('"""Module: run `pip install x` by hand."""\ndef f(seg):\n    """The words after `pip install` / `pip3 install`."""\n'
          '    out = [f"npm install without --offline: {seg!r}", f"pip install without --no-index: {seg!r}"]\n'
          '    cmd = ["pip", "install", "pyyaml==6.0.2"]\n    line = "npm install left-pad@1.3.0"\n    return out, cmd, line\n')
    got = [n for n, _ in py_command_lines(py)]
    bad += got != [5, 6]
    print(f"{'ok  ' if got == [5, 6] else 'FAIL'} a .py docstring and an f-string message are not commands; an argv list and a command string are ({got})")
    # A variable is filled from the same file; one it cannot read fails.
    filled = expand("@gitlawb/$PKG@$VERSION", assignments('VERSION=0.8.1\ncase x in a) PKG=gl-a;; b) PKG=gl-b;; esac'))
    unread = expand("$NOPE==1", {})
    ok_vars = filled == ["@gitlawb/gl-a@0.8.1", "@gitlawb/gl-b@0.8.1"] and unread is None
    print(f"{'ok  ' if ok_vars else 'FAIL'} shell variables: filled from the file, or a failure")
    # Row 221 (guard 455): a bad line and an unreachable registry are each annotated with the line and their status.
    report = {"failures": [{"at": "acme/skills@abc1234/SKILL.md:12", "command": "pip install left-pad", "reason": "left-pad: no version or commit pin"},
                           {"at": "hivepunk-1:skills/x/SKILL.md:3", "command": "pip install pyyaml==6.0.2", "reason": "pyyaml: its registry could not be read, so it fails closed (x)"}]}
    notes = annotations(report)
    ok_notes = (len(notes) == 3 and "1 bad line, 1 registry unreachable" in notes[0]
                and notes[1].startswith("::error title=skill-install line, registry bad line::line acme/skills@abc1234/SKILL.md:12: bad line")
                and "line hivepunk-1:skills/x/SKILL.md:3: unreachable" in notes[2] and annotations({"failures": []}) == [])
    print(f"{'ok  ' if ok_notes else 'FAIL'} a failing line is annotated with its place and its status (bad line or unreachable)")
    return 1 if bad or not closed or any(quiet) or not ok_vars or not ok_notes else 0


def live_fixture():
    """Guard 393 against PyPI now: graphql-cop is not a package its tool's author published."""
    rows = check_text("pip install graphql-cop", load_sources(), live_fetch)
    problems = [p for _, _, ps, _ in rows for p in ps]
    print("\n".join(problems) or "PASSED (wrong)")
    return 0 if problems else 1


if __name__ == "__main__":
    args = sys.argv[1:]
    try:
        if args[:1] == ["--fixtures"] and len(args) == 2:
            sys.exit(fixtures(pathlib.Path(args[1])))
        if args == ["--live-case"]:
            sys.exit(live_fixture())
        if args[:1] == ["--readme-fixtures"] and len(args) == 2:
            sys.exit(readme_fixtures(pathlib.Path(args[1])))
        if args[:1] == ["--annotate"] and len(args) in (2, 3):
            text = pathlib.Path(args[1]).read_text(encoding="utf-8", errors="replace").strip() if pathlib.Path(args[1]).exists() else ""
            try:
                report = json.loads(text) if text else None
            except ValueError:
                report = None
            if not isinstance(report, dict):
                print(f"::error title={args[2] if len(args) == 3 else 'skill-install'}: no report::the check printed no report (a STOP): its reason is the line above in the step log, registry unreachable or nothing read")
                sys.exit(0)
            print("\n".join(annotations(report, args[2] if len(args) == 3 else "skill-install")))
            sys.exit(0)
        if args == ["--readme-live-case"]:
            sys.exit(readme_live_fixture())
        if args[:1] == ["--readme"] and len(args) == 4 and args[2] == "--repo":
            rows = readme_rows(si.read_text(pathlib.Path(args[1])), args[3], live_fetch)
            print(json.dumps([{k: v for k, v in r.items() if k not in ("maintainers", "npm")} for r in rows], indent=2))
            sys.exit(1 if any(r["problems"] for r in rows) else 0)
        if args[:1] == ["--docs"] and len(args) == 2:
            report = docs_scan(pathlib.Path(args[1]))
            print(json.dumps(report, separators=(",", ":"))[:58_000])
            sys.exit(1 if report["failures"] else 0)
        if not args or args[0].startswith("-") and args[0] != "--self":
            raise si.Stop(si.EMPTY, "ROOT", "no scan root named")
        own = pathlib.Path(args[args.index("--self") + 1]) if "--self" in args else None
        root = None if args[0] == "--self" else pathlib.Path(args[0])
        report = scan(root, own)
        # The record travels through a step output (60 KB): past that, the failures are cut with the count kept.
        text = json.dumps(report, separators=(",", ":"))
        if len(text) > 58_000:
            report["failures_total"] = len(report["failures"])
            while len(json.dumps(report, separators=(",", ":"))) > 58_000 and report["failures"]:
                report["failures"] = report["failures"][: max(1, len(report["failures"]) * 3 // 4)]
            report["failures_shown"] = len(report["failures"])
            text = json.dumps(report, separators=(",", ":"))
        print(text)
        sys.exit(1 if report["failures"] else 0)
    except si.Stop as stop:
        print(stop.line(), file=sys.stderr)
        sys.exit(si.EXIT_STOP)
