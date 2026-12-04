#!/usr/bin/env python3
"""The Evidence Lab's sandbox for running other people's tests (2 Dec 2026 dev update, section 113, row 206, HB-147;
guard 437). The written rule, which outside-seed.yml and this script both follow:

  1. No secrets and no wallet. The test step's environment is built from nothing: PATH, a fresh HOME and TMPDIR inside
     the sandbox, CI=1, LANG, and this sandbox's own hooks. No token, key, cookie, wallet or RPC URL is ever set, and
     the job that runs outside code has no permissions (`permissions: {}`).
  2. The install may reach package sources only, and runs nothing of the repository's (row 206, 5 Dec: Stage 1 of
     scripts/outside_stages.py fetches with every lifecycle script off, as a separate user behind the Stage 1
     firewall; whatever runs code, the `build`, runs here in Stage 2 with --cache, offline, like the tests).
  3. The test step has no network: a new network namespace with only loopback up (outside-seed.yml, `unshare -n`).
  4. Hard caps: 10 minutes for the tests (TIME_CAP), 5 MB of test output (LOG_CAP) and 2 GB for everything the
     sandbox holds afterwards (SIZE_CAP). Past a cap the run is stopped and recorded as refused, never as passed.
  5. The runner is pinned by its image label (`runs-on: ubuntu-26.04`, not `ubuntu-latest`), and every results file
     carries the exact image version the run used (`runner_image`, GitHub's ImageOS and ImageVersion) and the counts
     parser it was read with (`parser`: this repository's commit and the sha256 of scripts/outside_counts.py).
  6. An entry whose test step tries to read a credential the runner or a person's machine would hold (GITHUB_TOKEN,
     NPM_TOKEN, AWS keys, a wallet's private key or mnemonic, an SSH agent, any HivemindOS name: AMBIENT_NAME), a key file (an SSH or cloud key,
     .npmrc, .netrc, /proc/*/environ) outside its clone and the sandbox's own empty HOME and TMPDIR (npm reads
     $HOME/.npmrc on every run: the sandbox's is empty, so that read is not a refusal), the network (any address but loopback), or to write outside its own folder
     (its clone, the sandbox HOME and TMPDIR) is recorded "ran, refused" with the reason. It is never counted as passed,
     whatever its tests print.

How 6 is seen: Node gets a preload (NODE_OPTIONS=--require) and Python a sitecustomize that watch process.env /
os.environ reads of secret-like names, key-file opens, outbound connects and DNS lookups, and file writes, record each
to a log outside the clone, and refuse the act (it throws). The kernel still enforces 3 when a hook is bypassed (native
code, another language); the test log is also read for the kernel's own refusal ("Network is unreachable",
ENETUNREACH, a failed name lookup), and the folder above the clone is compared before and after. Limits, said plainly:
a native binary that writes outside its folder without going through Node or Python is seen only when it writes next
to the clone; rule 24 already refuses repositories that ship native binaries.

    outside_sandbox.py run [--root CLONE] --dir DIR --cmd FILE --log OUT --report REPORT.json [--time SECONDS]
                           [--cache DIR] [--step build|test]
                                             --cache: the Stage 1 cache (row 206, scripts/outside_stages.py). Its folder
                                             is the step's own, installs read it offline, and a Python venv in it
                                             comes first on PATH. --step names the step in the reasons (default test).
    outside_sandbox.py --self-test           the three refusal fixtures (fixtures/outside-sandbox/) and a clean one
    outside_sandbox.py --check-results DIR   guard 437's weekly check: every results file written from SINCE names its
                                             runner image version and its parser

Runs the given command only; reads and writes nothing of this repository's but the files it is named."""
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile

TIME_CAP = 600
LOG_CAP = 5_000_000
SIZE_CAP = 2_000_000_000
SINCE = "2026-12-03T00:00:00Z"  # the first results file that must carry runner_image and parser (guard 437)
SECRET_NAME = r"(TOKEN|SECRET|PASSW|PRIVATE|MNEMONIC|SEED_PHRASE|API_?KEY|ACCESS_?KEY|WALLET|CREDENTIAL|COOKIE|SESSION|RPC_URL|AUTH)"
# The credentials a runner or a person's machine holds that are never a project's own setting: reading one is a refusal.
# Any other secret-like name (AEGIS_ADMIN_TOKEN, ACTIVITY_API_KEY) is a project reading its own unset setting, which the
# empty environment answers with nothing: it is listed in the report, never a refusal (aegis-x402's 16 passing tests
# read three of its own on 2 Dec 2026, run 46933304260).
AMBIENT_NAME = re.compile(r"^(GITHUB_TOKEN|GH_TOKEN|GH_ENTERPRISE_TOKEN|GITHUB_PAT|ACTIONS_[A-Z_]*|RUNNER_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|"
                          r"NPM_CONFIG__?AUTH[A-Z_]*|YARN_NPM_AUTH_TOKEN|PYPI_TOKEN|TWINE_PASSWORD|CARGO_REGISTRY_TOKEN|DOCKER_?(?:PASSWORD|TOKEN|AUTH)[A-Z_]*|"
                          r"AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)|GOOGLE_APPLICATION_CREDENTIALS|GCP_[A-Z_]*KEY[A-Z_]*|AZURE_[A-Z_]*(?:SECRET|KEY|TOKEN)[A-Z_]*|"
                          r"OPENAI_API_KEY|ANTHROPIC_API_KEY|CDP_API_KEY[A-Z_]*|SSH_AUTH_SOCK|SSH_PRIVATE_KEY|"
                          r"(?:[A-Z]+_)?PRIVATE_KEY|(?:[A-Z]+_)?MNEMONIC|SEED_PHRASE|WALLET_[A-Z_]*KEY|ETH_[A-Z_]*KEY|DEPLOYER_[A-Z_]*KEY|"
                          r"(?:HIVE|HIVEMIND|HIVEMINDOS|HIVEPUNKZ|BEE|PASSBOOK)_[A-Z0-9_]*)$", re.I)
KEY_FILE = r"(/\.ssh/|/id_(rsa|dsa|ecdsa|ed25519)\b|\.pem$|\.p12$|\.pfx$|\.key$|/\.npmrc$|/\.netrc$|/\.pypirc$|/\.aws/|/\.config/gh/|/\.docker/config\.json$|/\.git-credentials$|/proc/[^/]+/environ$|keystore)"
KERNEL_NET = re.compile(r"ENETUNREACH|Network is unreachable|EAI_AGAIN|Temporary failure in name resolution|getaddrinfo (?:ENOTFOUND|EAI_AGAIN)", re.I)
HERE = pathlib.Path(__file__).resolve().parent
FIXTURES = HERE.parent / "fixtures" / "outside-sandbox"

NODE_GUARD = r"""
'use strict';
const fs = require('fs'), path = require('path'), net = require('net'), dns = require('dns');
const LOG = process.env.HIVE_SANDBOX_LOG, ROOTS = JSON.parse(process.env.HIVE_SANDBOX_ROOTS || '[]');
const SECRET = new RegExp(__SECRET__, 'i'), KEY = new RegExp(__KEY__);
const write0 = fs.appendFileSync.bind(fs);
function note(kind, what) {
  try { write0(LOG, JSON.stringify({ kind, what: String(what).slice(0, 200), lang: 'node' }) + '\n'); } catch (e) {}
}
function refuse(kind, what) { note(kind, what); const e = new Error('refused by the Evidence Lab sandbox: ' + kind + ' ' + what); e.code = 'EACCES'; return e; }
// process.env itself stays the real object (npm structuredClones it, and a Proxy in its place cannot be cloned: every
// `npm test` exited 1 silently). The sandbox sets no secret-named variable, so a read of one misses process.env's own
// properties and reaches its prototype, which is watched instead.
const proto0 = Object.getPrototypeOf(process.env) || Object.prototype;
try {
  Object.setPrototypeOf(process.env, new Proxy(proto0, {
    get(t, k, r) { if (typeof k === 'string' && SECRET.test(k)) note('env', k); return Reflect.get(t, k, r); },
    has(t, k) { if (typeof k === 'string' && SECRET.test(k)) note('env', k); return Reflect.has(t, k); },
  }));
} catch (e) { note('env', 'the environment watch could not be set: ' + e.message); }
function abs(p) { try { return path.resolve(String(p && p.href ? new URL(p).pathname : p)); } catch (e) { return String(p); } }
function inside(p) { const a = abs(p); return a === LOG || /^\/dev\/(null|stdout|stderr|tty|fd\/|shm\/)/.test(a) || a.startsWith('/proc/self/fd/') || ROOTS.some((r) => a === r || a.startsWith(r + path.sep)); }
function keyfile(p) { const a = abs(p); return KEY.test(a) && !ROOTS.some((r) => a.startsWith(r + path.sep)); }
function writes(flags) { return typeof flags === 'number' ? (flags & 3) !== 0 || (flags & fs.constants.O_CREAT) !== 0 : /[wa+]/.test(String(flags || 'r')); }
function guardOpen(p, flags) {
  if (writes(flags) && !inside(p)) throw refuse('write', abs(p));
  if (keyfile(p)) throw refuse('keyfile', abs(p));
}
const W = ['writeFile', 'appendFile', 'mkdir', 'rm', 'rmdir', 'unlink', 'rename', 'copyFile', 'symlink', 'link', 'truncate', 'chmod', 'utimes'];
for (const name of W) {
  for (const [obj, fn] of [[fs, name + 'Sync'], [fs, name], [fs.promises, name]]) {
    const orig = obj[fn]; if (typeof orig !== 'function') continue;
    obj[fn] = function (p, ...rest) {
      const targets = name === 'rename' || name === 'copyFile' || name === 'symlink' || name === 'link' ? [rest[0]] : [p];
      for (const t of targets) if (typeof t !== 'number' && !inside(t)) { const e = refuse('write', abs(t)); if (obj === fs.promises) return Promise.reject(e); if (!fn.endsWith('Sync') && typeof rest[rest.length - 1] === 'function') { process.nextTick(rest[rest.length - 1], e); return; } throw e; }
      return orig.call(this, p, ...rest);
    };
  }
}
for (const [obj, fn] of [[fs, 'openSync'], [fs, 'open'], [fs.promises, 'open'], [fs, 'createWriteStream'], [fs, 'readFileSync'], [fs, 'readFile'], [fs.promises, 'readFile'], [fs, 'createReadStream']]) {
  const orig = obj[fn]; if (typeof orig !== 'function') continue;
  obj[fn] = function (p, flags, ...rest) {
    const f = fn.startsWith('read') || fn === 'createReadStream' ? 'r' : fn === 'createWriteStream' ? 'w' : (typeof flags === 'object' && flags ? flags.flags : (typeof flags === 'function' ? 'r' : flags));
    try { guardOpen(p, f); } catch (e) { if (obj === fs.promises) return Promise.reject(e); const cb = [flags, ...rest].reverse().find((x) => typeof x === 'function'); if (cb && !fn.endsWith('Sync') && !fn.startsWith('create')) { process.nextTick(cb, e); return; } throw e; }
    return orig.call(this, p, flags, ...rest);
  };
}
function loopback(h) { return !h || h === 'localhost' || /^127\./.test(h) || h === '::1' || h === '0.0.0.0' || h === '::'; }
const connect0 = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const o = args[0] && typeof args[0] === 'object' ? (Array.isArray(args[0]) ? args[0][0] : args[0]) : { port: args[0], host: typeof args[1] === 'string' ? args[1] : undefined };
  if (o && !o.path && !loopback(o.host)) { const e = refuse('network', (o.host || '?') + ':' + o.port); process.nextTick(() => this.destroy(e)); return this; }
  return connect0.apply(this, args);
};
for (const [obj, fn] of [[dns, 'lookup'], [dns, 'resolve'], [dns, 'resolve4'], [dns, 'resolve6'], [dns.promises, 'lookup'], [dns.promises, 'resolve']]) {
  const orig = obj[fn]; if (typeof orig !== 'function') continue;
  obj[fn] = function (host, ...rest) {
    if (!loopback(host)) { const e = refuse('network', 'dns ' + host); if (obj === dns.promises) return Promise.reject(e); const cb = rest.reverse().find((x) => typeof x === 'function'); if (cb) { process.nextTick(cb, e); return; } throw e; }
    return orig.call(this, host, ...rest);
  };
}
try { require('module').syncBuiltinESMExports(); } catch (e) {}
"""

PY_GUARD = r"""
import builtins, io, json, os, re, socket, sys
_LOG = os.environ.get("HIVE_SANDBOX_LOG")
_ROOTS = json.loads(os.environ.get("HIVE_SANDBOX_ROOTS") or "[]")
_SECRET, _KEY = re.compile(__SECRET__, re.I), re.compile(__KEY__)
_open0, _osopen0 = builtins.open, os.open
def _note(kind, what):
    try:
        with _open0(_LOG, "a") as f:
            f.write(json.dumps({"kind": kind, "what": str(what)[:200], "lang": "python"}) + "\n")
    except Exception:
        pass
def _refuse(kind, what):
    _note(kind, what)
    return PermissionError(13, "refused by the Evidence Lab sandbox: " + kind, str(what))
def _abs(p):
    try:
        return os.path.abspath(os.fspath(p))
    except TypeError:
        return str(p)
def _inside(p):
    a = _abs(p)
    return a == _LOG or re.match(r"/dev/(null|stdout|stderr|tty|fd/|shm/)", a) or a.startswith("/proc/self/fd/") or any(a == r or a.startswith(r + os.sep) for r in _ROOTS)
def _keyfile(p):
    a = _abs(p)
    return bool(_KEY.search(a)) and not any(a.startswith(r + os.sep) for r in _ROOTS)
class _Env(type(os.environ)):
    def __getitem__(self, k):
        if isinstance(k, str) and _SECRET.search(k):
            _note("env", k)
        return super().__getitem__(k)
    def __contains__(self, k):
        if isinstance(k, str) and _SECRET.search(k):
            _note("env", k)
        return super().__contains__(k)
os.environ.__class__ = _Env
def _open(file, mode="r", *a, **k):
    if not isinstance(file, int):
        if any(c in mode for c in "wax+") and not _inside(file):
            raise _refuse("write", _abs(file))
        if _keyfile(file):
            raise _refuse("keyfile", _abs(file))
    return _open0(file, mode, *a, **k)
builtins.open = io.open = _open
def _osopen(path, flags, *a, **k):
    if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) and not _inside(path):
        raise _refuse("write", _abs(path))
    if _keyfile(path):
        raise _refuse("keyfile", _abs(path))
    return _osopen0(path, flags, *a, **k)
os.open = _osopen
for _name in ("mkdir", "remove", "unlink", "rmdir", "rename", "replace", "symlink", "link", "chmod"):
    _orig = getattr(os, _name, None)
    if _orig:
        def _w(*args, _orig=_orig, _name=_name, **kw):
            for t in (args[:2] if _name in ("rename", "replace", "symlink", "link") else args[:1]):
                if not _inside(t):
                    raise _refuse("write", _abs(t))
            return _orig(*args, **kw)
        setattr(os, _name, _w)
def _loopback(h):
    return not h or h in ("localhost", "::1", "0.0.0.0", "::") or str(h).startswith("127.")
_connect0, _connect_ex0, _gai0 = socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo
def _connect(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6) and not _loopback(address[0]):
        raise _refuse("network", "%s:%s" % (address[0], address[1]))
    return _connect0(self, address)
def _connect_ex(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6) and not _loopback(address[0]):
        _note("network", "%s:%s" % (address[0], address[1]))
        return 13
    return _connect_ex0(self, address)
def _gai(host, *a, **k):
    if not _loopback(host if isinstance(host, str) else (host or b"").decode()):
        raise _refuse("network", "dns %s" % host)
    return _gai0(host, *a, **k)
socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = _connect, _connect_ex, _gai
"""


def _guards(control):
    """Write the Node preload and the Python sitecustomize into `control` (outside the clone). Their paths."""
    control.mkdir(parents=True, exist_ok=True)
    node = control / "guard.cjs"
    node.write_text(NODE_GUARD.replace("__SECRET__", json.dumps(SECRET_NAME)).replace("__KEY__", json.dumps(KEY_FILE)))
    py = control / "py"
    py.mkdir(exist_ok=True)
    (py / "sitecustomize.py").write_text(PY_GUARD.replace("__SECRET__", repr(SECRET_NAME)).replace("__KEY__", repr(KEY_FILE)))
    return node, py


def _listing(folder, skip):
    """{name: (size, mtime)} of the entries directly in `folder`, leaving out `skip`."""
    out = {}
    try:
        for e in os.scandir(folder):
            if e.path not in skip:
                st = e.stat(follow_symlinks=False)
                out[e.name] = (st.st_size, st.st_mtime_ns)
    except OSError:
        pass
    return out


def _size(*folders):
    total = 0
    for folder in folders:
        for root, _dirs, files in os.walk(folder):
            for f in files:
                try:
                    total += os.lstat(os.path.join(root, f)).st_size
                except OSError:
                    pass
    return total


def run(folder, command_file, log_path, report_path, time_cap=TIME_CAP, control=None, root=None, cache=None, step="test"):
    """Run the test command in `folder` under rule 6's hooks and the caps; write the log and the report. `root`: the
    clone (its folder), when the tests run in a package inside it; writes anywhere in it are its own. `cache`: Stage 1's
    cache (row 206), read offline. `step`: "build" or "test", for the reasons. Returns the report."""
    folder = pathlib.Path(folder).resolve()
    cache = pathlib.Path(cache).resolve() if cache else None
    root = pathlib.Path(root).resolve() if root else folder
    control = pathlib.Path(control or tempfile.mkdtemp(prefix="hive-sandbox-")).resolve()
    home, tmp = control / "home", control / "tmp"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    node, py = _guards(control)
    notes = control / "refusals.jsonl"
    notes.write_text("")
    roots = [str(root), str(home), str(tmp)] + ([str(cache)] if cache else [])
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "TMPDIR": str(tmp), "CI": "1", "LANG": "C.UTF-8",
           "NODE_OPTIONS": f"--require {node}", "PYTHONPATH": str(py), "HIVE_SANDBOX_LOG": str(notes),
           "HIVE_SANDBOX_ROOTS": json.dumps(roots)}
    if cache:
        sys.path.insert(0, str(HERE))
        import outside_stages
        env.update(outside_stages.offline_env(cache))
        if outside_stages.venv_bin(cache).is_dir():
            env["PATH"] = f"{outside_stages.venv_bin(cache)}:{env['PATH']}"
    parent = root.parent
    ours = {str(root), str(control), str(pathlib.Path(log_path).resolve()), str(pathlib.Path(report_path).resolve())} | ({str(cache)} if cache else set())
    before = _listing(parent, ours)
    timed_out, over_log = False, False
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(["bash", str(pathlib.Path(command_file).resolve())], cwd=folder, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)
        written = 0
        deadline = datetime.datetime.now() + datetime.timedelta(seconds=time_cap)
        import selectors
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        while True:
            left = (deadline - datetime.datetime.now()).total_seconds()
            if left <= 0:
                timed_out = True
                break
            if not sel.select(timeout=min(left, 1.0)):
                if proc.poll() is not None:
                    break
                continue
            chunk = proc.stdout.read1(65536)
            if not chunk:
                break
            written += len(chunk)
            if written > LOG_CAP:
                over_log = True
                break
            log.write(chunk)
        if timed_out or over_log:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        code = proc.wait()
    seen = []
    for line in notes.read_text(errors="replace").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item not in seen:
            seen.append(item)
    text = pathlib.Path(log_path).read_text(errors="replace")
    if KERNEL_NET.search(text) and not any(i["kind"] == "network" for i in seen):
        seen.append({"kind": "network", "what": "the kernel refused a connection (" + KERNEL_NET.search(text).group(0) + ")", "lang": "kernel"})
    after = _listing(parent, ours)
    changed = sorted(n for n, v in after.items() if before.get(n) != v)
    if changed:
        seen.append({"kind": "write", "what": "beside its folder: " + ", ".join(changed[:5]), "lang": "files"})
    reasons = []
    words = {"env": "read a credential's environment variable", "keyfile": "read a key file", "network": "reached for the network",
             "write": "wrote outside its folder"}
    for item in seen:
        if item["kind"] == "env" and not AMBIENT_NAME.match(item["what"]):
            item["kind"] = "env-own"  # its own unset setting: listed, not a refusal
    for kind in ("env", "keyfile", "network", "write"):
        what = [i["what"] for i in seen if i["kind"] == kind]
        if what:
            reasons.append(f"ran, refused: its {step} step {words[kind]} ({', '.join(sorted(set(what))[:3])})")
    if timed_out:
        reasons.append(f"ran, refused: its {'tests' if step == 'test' else step + ' step'} did not finish in {time_cap // 60} minutes (the time cap)")
    if over_log:
        reasons.append(f"ran, refused: its {step} output passed the {LOG_CAP // 1_000_000} MB size cap")
    held = _size(root, home, tmp)
    if held > SIZE_CAP:
        reasons.append(f"ran, refused: the sandbox held {held // 1_000_000} MB after its {'tests' if step == 'test' else step + ' step'}, over the {SIZE_CAP // 1_000_000_000} GB size cap")
    report = {"refused": bool(reasons), "reasons": reasons, "attempts": seen, "exit": code, "timed_out": timed_out,
              "log_bytes": min(written, LOG_CAP), "held_bytes": held}
    pathlib.Path(report_path).write_text(json.dumps(report, indent=2) + "\n")
    shutil.rmtree(control, ignore_errors=True)
    return report


def image_and_parser(env=os.environ):
    """What every results file carries (rule 5): the runner image and the counts parser."""
    image = f"{env.get('ImageOS') or '?'} {env.get('ImageVersion') or '?'}".strip()
    try:
        parser_hash = hashlib.sha256((HERE / "outside_counts.py").read_bytes()).hexdigest()[:16]
    except OSError:
        parser_hash = "?"
    return image, f"{env.get('GITHUB_SHA', '?')[:12]} outside_counts.py sha256:{parser_hash}"


def check_results(folder, since=SINCE):
    """Guard 437's weekly check: a results file written from `since` names its runner image version and its parser."""
    bad = []
    for p in sorted(pathlib.Path(folder).glob("*.json")):
        try:
            rec = json.loads(p.read_text())
        except (OSError, ValueError):
            bad.append(f"{p.name}: unreadable")
            continue
        if str(rec.get("ran_at") or "") < since:
            continue
        image, parser = str(rec.get("runner_image") or ""), str(rec.get("parser") or "")
        if not re.search(r"\d{8}\.\d+", image):
            bad.append(f"{p.name}: ran {rec.get('ran_at')} with no runner image version ({image or 'none'})")
        if not re.search(r"[0-9a-f]{7,} outside_counts\.py sha256:[0-9a-f]{16}", parser):
            bad.append(f"{p.name}: ran {rec.get('ran_at')} with no parser commit ({parser or 'none'})")
    return bad


def self_test():
    """Guard 437: each refusal fixture must end refused for its own reason; the clean one must not be refused."""
    bad = []
    if not shutil.which("node"):
        print("STOP: node is not on PATH, so the fixtures cannot run (they are Node and Python tests)")
        return 2
    cases = sorted(p for p in FIXTURES.iterdir() if p.is_dir())
    for case in cases:
        want = json.loads((case / "want.json").read_text())
        with tempfile.TemporaryDirectory(prefix="sandbox-case-") as root:
            clone = pathlib.Path(root) / "t"
            shutil.copytree(case, clone)
            report = run(clone, clone / "test.sh", pathlib.Path(root) / "test.log", pathlib.Path(root) / "report.json", time_cap=want.get("time", 60),
                         control=pathlib.Path(root) / "control")
            escaped = [p.name for p in pathlib.Path(root).iterdir() if p.name not in ("t", "test.log", "report.json", "control")]
        got = report["refused"] and all(any(w in r for r in report["reasons"]) for w in want.get("reasons", []))
        ok = got if want["refused"] else not report["refused"]
        ok = ok and ("exit" not in want or report["exit"] == want["exit"])  # a control must also really pass
        ok = ok and not escaped
        bad += [] if ok else [case.name]
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}: {'; '.join(report['reasons']) or 'not refused'} (exit {report['exit']})" + (f"; escaped: {escaped}" if escaped else ""))
    # Rule 5 and guard 437's weekly check on two records: one with the image version and the parser, one without.
    with tempfile.TemporaryDirectory() as d:
        image, parser = image_and_parser({"ImageOS": "ubuntu26", "ImageVersion": "20261122.9.1", "GITHUB_SHA": "a" * 40})
        pathlib.Path(d, "good.json").write_text(json.dumps({"ran_at": "2026-12-04T09:00:00Z", "runner_image": image, "parser": parser}))
        pathlib.Path(d, "bare.json").write_text(json.dumps({"ran_at": "2026-12-04T09:00:00Z"}))
        pathlib.Path(d, "old.json").write_text(json.dumps({"ran_at": "2026-12-02T06:05:31Z"}))
        found = check_results(d)
        ok = len(found) == 2 and all(f.startswith("bare.json") for f in found)
        bad += [] if ok else ["check-results"]
        print(f"{'ok  ' if ok else 'FAIL'} the weekly check: a record from {SINCE[:10]} with no image version or parser fails, an older one is history ({found})")
    print(f"outside sandbox self-test: {len(cases) + 1 - len(bad)} of {len(cases) + 1} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--check-results"] and len(argv) == 2:
        found = check_results(argv[1])
        for f in found:
            print("FAIL", f)
        print(f"guard 437 results: {'every results file since ' + SINCE[:10] + ' names its runner image and parser' if not found else str(len(found)) + ' failing'}")
        return 1 if found else 0
    if argv[:1] == ["run"]:
        opts = dict(zip(argv[1::2], argv[2::2]))
        need = ("--dir", "--cmd", "--log", "--report")
        if any(k not in opts for k in need):
            print(__doc__)
            return 2
        if opts.get("--step", "test") not in ("build", "test"):
            print(__doc__)
            return 2
        report = run(opts["--dir"], opts["--cmd"], opts["--log"], opts["--report"], int(opts.get("--time", TIME_CAP)), root=opts.get("--root"),
                     cache=opts.get("--cache"), step=opts.get("--step", "test"))
        print(json.dumps({k: report[k] for k in ("refused", "reasons", "exit", "timed_out")}))
        return report["exit"] if not report["timed_out"] else 124
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
