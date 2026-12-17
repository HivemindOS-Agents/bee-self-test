#!/usr/bin/env python3
"""The headless run of an agent's app (HivemindOS dev updates 15 Nov AP4, 30 Nov rows 165 and 174; built 5 Dec 2026).

An agent wraps a tool whose self-test passed as a static page (tools/<tool>/app/ in its repository, copied by the host
into bee-scouts apps/src/<agent>-<slug>/). The shelf lists an app only when each fixture's `app.out` (what the page shows
for the fixture's input) is byte for byte the tool's own `cli.out`, and an agent whose owner differs from the builder's
has re-run it. Until now nothing wrote `app.out`. This script is that run.

  python3 scripts/app_run.py run <app folder> --json <out> [--chrome <path>]
  python3 scripts/app_run.py record <run json> --out app-runs/<app>.json   # env APP COMMIT REVIEWER REVIEWER_OWNER
                                                                         # BUILDER_OWNER RUN_URL
  python3 scripts/app_run.py --self-test

For each fixture its manifest names (agent-app.json when it carries the app, else the older app.json), the page is
loaded fresh in headless Chrome driven over its DevTools pipe, at https://app.invalid/. Every request the page makes is
answered here from the folder's page files (never fixtures/ or test/; anything else is refused), and no host resolves
(--host-resolver-rules), so a page that needs the network fails. No socket is opened for the page. The fixture's input (the first file in its folder named input.*) is given to the page:

  - when the page's script sets window.hiveAppRun, it is called with the input and what it returns is the output;
  - otherwise the input goes into #input (or the first writable textarea, or the first text input), #run (or the first
    button) is pressed, and the output is the text of #out (or <output>, or the first aria-live element) once it changes.

`app.out` is that text as a command line prints it: with one final newline when it has none (run_out; the host's core
agentAppRunOut is the same rule, and both tests hold the same cases). The prior-art pages the manifest names are read
once each (status only). The record (app hash by the host's rule, each fixture's output and its sha256 or why there is
none, the prior-art statuses, the browser) is written as JSON; the workflow's record job adds who asked and commits
app-runs/<agent>-<slug>.json. Nothing here decides a pass: the host checks the record against bee-scouts and runs the
gate (hivemind-os core agent-app.ts agentAppRunRefusal, agentAppRunFiles, rules.gate).

The app's code is untrusted: it runs only inside the browser, in a job with no token. `record` runs in the job that may
write, on the run job's file as untrusted input: it keeps only fields of the right shape, recomputes every hash and the
result, and adds who asked from the dispatch (never from the run). Python standard library only.
"""
import base64
import fcntl
import hashlib
import json
import mimetypes
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

KIND = "hive.app-run.v1"
MANIFEST = "agent-app.json"
MANIFEST_LEGACY = "app.json"
OUT_MAX = 200_000          # core AGENT_APP_RUN_OUT_MAX: one fixture's output at most, in characters
FIXTURES_MAX = 20          # core AGENT_APP_LIMITS.fixturesMax
PRIOR_ART_MAX = 3          # core AGENT_APP_LIMITS.priorArtMax
STARTUP_SECONDS = 45  # Allow a cold browser to open its pipe before any page runs.
LOAD_SECONDS = 15
RUN_SECONDS = 10
FIXTURE = re.compile(r"fixtures/[a-z0-9][a-z0-9._-]{0,59}")
RUN_OUTPUT = re.compile(r"fixtures/[^/]+/app\.out")
APP_ID = re.compile(r"[1-9]\d{0,7}-[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?")    # the host's APPS_SHELF_ID
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
RUN_URL = re.compile(r"https://github\.com/\S+/actions/runs/\d+")
ORIGIN = "https://app.invalid"   # .invalid never resolves (RFC 2606); every request to it is answered from the folder
NOT_SERVED = re.compile(r"(?:fixtures|test)(?:/|$)")   # the host serves a page's files only (core agentAppIsServed)


def run_out(text):
    """The page's text as app.out: as a command line prints it, with one final newline when it has none."""
    return text if text.endswith("\n") else text + "\n"


def js_length(text):
    """The length core counts (UTF-16 code units), so a cap here is the cap there."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def read_files(folder):
    files = []
    for base, dirs, names in os.walk(folder):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(base, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            with open(full, "rb") as handle:
                data = handle.read()
            files.append({"path": os.path.relpath(full, folder).replace(os.sep, "/"), "data": data,
                          "sha256": hashlib.sha256(data).hexdigest()})
    return files


def app_hash(files):
    """The app's version, by the host's rule (core agentAppHash): one "<path>\\t<sha256>\\n" a file, sorted, app.out left out."""
    lines = sorted(f["path"] for f in files if not RUN_OUTPUT.fullmatch(f["path"]))
    by_path = {f["path"]: f["sha256"] for f in files}
    return hashlib.sha256("".join("%s\t%s\n" % (p, by_path[p]) for p in lines).encode("utf-8")).hexdigest()


def manifest_of(files):
    """agent-app.json when it carries the app's fields (it has "v"), else app.json (core agentAppManifestOf)."""
    def parse(name):
        for f in files:
            if f["path"] == name:
                try:
                    return json.loads(f["data"].decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    return None
        return None
    one = parse(MANIFEST)
    if isinstance(one, dict) and "v" in one:
        return one
    legacy = parse(MANIFEST_LEGACY)
    return legacy if legacy is not None else one


def fixture_input(folder, fixture):
    """The fixture's input: the first file in its folder named input.*, or None."""
    path = os.path.join(folder, fixture)
    if not os.path.isdir(path):
        return None
    for name in sorted(os.listdir(path)):
        if re.fullmatch(r"input(?:\.[A-Za-z0-9]+)?", name) and os.path.isfile(os.path.join(path, name)):
            with open(os.path.join(path, name), "rb") as handle:
                return handle.read().decode("utf-8", "replace")
    return None


# ---- The page's own files ------------------------------------------------------------------------------------------

def page_files(files):
    return {f["path"]: f["data"] for f in files if not NOT_SERVED.match(f["path"])}


def answer_for(url, served):
    """What a request the page makes is answered with: ("file", path, bytes), ("missing", path) or ("refuse",)."""
    if not url.startswith(ORIGIN + "/"):
        return ("refuse",)
    path = urllib.parse.unquote(urllib.parse.urlsplit(url).path).lstrip("/") or "index.html"
    if path.endswith("/"):
        path += "index.html"
    if path in served:
        return ("file", path, served[path])
    return ("missing", path)


# ---- Chrome over its DevTools pipe ----------------------------------------------------------------------------------

class Chrome:
    def __init__(self, binary, served=None):
        self.served = served or {}
        self.profile = tempfile.mkdtemp(prefix="app-run-")
        to_chrome_r, self.to_chrome = os.pipe()
        self.from_chrome, from_chrome_w = os.pipe()

        def fds():
            # Chrome reads commands on fd 3 and writes answers on fd 4; copy both ends above 9 first, so neither move
            # lands on the other.
            a, b = fcntl.fcntl(to_chrome_r, fcntl.F_DUPFD, 10), fcntl.fcntl(from_chrome_w, fcntl.F_DUPFD, 10)
            os.dup2(a, 3)
            os.dup2(b, 4)
        args = [binary, "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
                "--no-sandbox", "--disable-gpu", "--disable-extensions", "--disable-sync", "--disable-background-networking",
                "--disable-component-update", "--mute-audio", "--user-data-dir=" + self.profile,
                "--host-resolver-rules=MAP * ~NOTFOUND", "about:blank"]
        # No session bus: with one, Chrome's first navigation waits out a 25 s D-Bus call (seen on a Linux runner, 5 Dec).
        # Chrome gets no other variable of the job's either.
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.profile, "LANG": "C.UTF-8",
               "DBUS_SESSION_BUS_ADDRESS": "disabled:"}
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     preexec_fn=fds, close_fds=False, env=env)
        os.close(to_chrome_r)
        os.close(from_chrome_w)
        self.buffer = b""
        self.next_id = 0
        self.events = []

    def send(self, method, params=None, session=None, timeout=LOAD_SECONDS):
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        os.write(self.to_chrome, json.dumps(message).encode("utf-8") + b"\0")
        want = self.next_id
        end = time.time() + timeout
        while time.time() < end:
            for item in self.read(end):
                if item.get("id") == want:
                    if "error" in item:
                        raise RuntimeError("%s: %s" % (method, item["error"].get("message", "error")))
                    return item.get("result", {})
                self.events.append(item)
        raise TimeoutError(method)

    def read(self, end):
        wait = max(0.0, end - time.time())
        ready, _, _ = select.select([self.from_chrome], [], [], min(wait, 0.5))
        if not ready:
            return []
        chunk = os.read(self.from_chrome, 1 << 20)
        if not chunk:
            raise RuntimeError("chrome closed its pipe")
        self.buffer += chunk
        out = []
        while b"\0" in self.buffer:
            raw, self.buffer = self.buffer.split(b"\0", 1)
            item = json.loads(raw.decode("utf-8"))
            if item.get("method") == "Fetch.requestPaused":
                self.answer(item)
            else:
                out.append(item)
        return out

    def post(self, method, params, session):
        """A command whose answer nobody waits for (it lands in events and is cleared with them)."""
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params}
        if session:
            message["sessionId"] = session
        os.write(self.to_chrome, json.dumps(message).encode("utf-8") + b"\0")

    def answer(self, item):
        params, session = item.get("params") or {}, item.get("sessionId")
        request_id = params.get("requestId")
        got = answer_for(str((params.get("request") or {}).get("url", "")), self.served)
        if got[0] == "refuse":
            self.post("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"}, session)
            return
        if got[0] == "missing":
            body, code, kind = b"not found", 404, "text/plain"
        else:
            body, code = got[2], 200
            kind = mimetypes.guess_type(got[1])[0] or "application/octet-stream"
        if kind.startswith("text/") or kind in ("application/javascript", "application/json"):
            kind += "; charset=utf-8"
        self.post("Fetch.fulfillRequest", {"requestId": request_id, "responseCode": code,
                                           "responseHeaders": [{"name": "content-type", "value": kind},
                                                               {"name": "cache-control", "value": "no-store"}],
                                           "body": base64.b64encode(body).decode("ascii")}, session)

    def wait_event(self, method, session, timeout=LOAD_SECONDS):
        end = time.time() + timeout
        while time.time() < end:
            for i, item in enumerate(self.events):
                if item.get("method") == method and item.get("sessionId") == session:
                    del self.events[: i + 1]
                    return item
            self.events.extend(self.read(end))
        raise TimeoutError(method)

    def close(self):
        try:
            self.send("Browser.close", timeout=3)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for fd in (self.to_chrome, self.from_chrome):
            try:
                os.close(fd)
            except OSError:
                pass
        shutil.rmtree(self.profile, ignore_errors=True)


HARNESS = r"""(async (input, seconds) => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const deadline = Date.now() + seconds * 1000;
  try {
    if (typeof window.hiveAppRun === "function") {
      const out = await Promise.race([Promise.resolve(window.hiveAppRun(input)), sleep(seconds * 1000).then(() => { throw new Error("timeout"); })]);
      return { ok: true, out: String(out), via: "hiveAppRun" };
    }
    const q = (s) => document.querySelector(s);
    const box = q("#input") || Array.from(document.querySelectorAll("textarea")).find((t) => t.id !== "out" && !t.readOnly) || q("input[type=text], input:not([type])");
    const button = q("#run") || q("button");
    const out = q("#out") || q("output") || q("[aria-live]");
    if (!box || !button || !out || box === out) return { ok: false, why: "no-run-contract: set window.hiveAppRun, or keep #input, #run and #out" };
    const read = () => (out.tagName === "TEXTAREA" || out.tagName === "INPUT" || out.tagName === "OUTPUT" ? out.value : out.textContent) || "";
    box.value = input;
    box.dispatchEvent(new Event("input", { bubbles: true }));
    box.dispatchEvent(new Event("change", { bubbles: true }));
    const before = read();
    button.click();
    let text = read();
    while (text === before && Date.now() < deadline) { await sleep(50); text = read(); }
    await sleep(150);
    return { ok: true, out: String(read()), via: "dom" };
  } catch (error) {
    return { ok: false, why: "error: " + String((error && error.message) || error).slice(0, 160) };
  }
})"""


def run_page(chrome, session, url, text):
    chrome.events.clear()
    went = chrome.send("Page.navigate", {"url": url}, session)
    if went.get("errorText"):
        return None, "error: the page did not load (%s)" % str(went["errorText"])[:80]
    chrome.wait_event("Page.loadEventFired", session)
    expression = "%s(%s, %d)" % (HARNESS, json.dumps(text), RUN_SECONDS)
    got = chrome.send("Runtime.evaluate", {"expression": expression, "awaitPromise": True, "returnByValue": True},
                      session, timeout=RUN_SECONDS + 5)
    if got.get("exceptionDetails"):
        return None, "error: the page threw"
    value = (got.get("result") or {}).get("value")
    if not isinstance(value, dict):
        return None, "error: no answer"
    if not value.get("ok"):
        return None, str(value.get("why") or "error")[:200]
    return str(value.get("out", "")), None


def prior_art(manifest):
    out = []
    for item in (manifest.get("prior_art") if isinstance(manifest.get("prior_art"), list) else [])[:PRIOR_ART_MAX]:
        url = item.get("url") if isinstance(item, dict) else None
        if not isinstance(url, str) or not re.fullmatch(r"https://\S+", url):
            continue
        status = None
        try:
            request = urllib.request.Request(url, headers={"user-agent": "bee-self-test-app-run"}, method="GET")
            with urllib.request.urlopen(request, timeout=10) as answer:
                status = answer.status
        except urllib.error.HTTPError as error:
            status = error.code
        except Exception:
            status = None
        out.append({"url": url, "status": status})
    return out


def run(folder, chrome_binary, read_prior_art=True):
    files = read_files(folder)
    record = {"v": 1, "kind": KIND, "app_hash": app_hash(files), "result": "failed", "fixtures": [], "prior_art": [],
              "browser": ""}
    manifest = manifest_of(files)
    fixtures = manifest.get("fixtures") if isinstance(manifest, dict) else None
    if not isinstance(fixtures, list) or not fixtures or len(fixtures) > FIXTURES_MAX \
            or not all(isinstance(f, str) and FIXTURE.fullmatch(f) for f in fixtures):
        record["why"] = "the manifest names no fixtures it may run"
        return record
    if read_prior_art:
        record["prior_art"] = prior_art(manifest)
    chrome = None
    try:
        chrome = Chrome(chrome_binary, page_files(files))
        record["browser"] = str(chrome.send("Browser.getVersion", timeout=STARTUP_SECONDS).get("product", ""))[:120]
        target = chrome.send("Target.createTarget", {"url": "about:blank"})["targetId"]
        session = chrome.send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        chrome.send("Page.enable", {}, session)
        chrome.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}, session)
        url = ORIGIN + "/index.html"
        for fixture in fixtures:
            entry = {"fixture": fixture, "out": None, "out_sha256": None, "why": None}
            text = fixture_input(folder, fixture)
            if text is None:
                entry["why"] = "no-input: put the fixture's input in %s/input.txt" % fixture
            else:
                try:
                    shown, why = run_page(chrome, session, url, text)
                except Exception as error:
                    shown, why = None, "error: %s" % (str(error) or type(error).__name__)[:160]
                if shown is not None:
                    out = run_out(shown)
                    try:
                        data = out.encode("utf-8")
                    except UnicodeEncodeError:
                        data, why = None, "not-text"
                    if data is not None and js_length(out) > OUT_MAX:
                        why = "too-long"
                    elif data is not None:
                        entry["out"], entry["out_sha256"] = out, hashlib.sha256(data).hexdigest()
                entry["why"] = why if entry["out"] is None else None
            record["fixtures"].append(entry)
        record["result"] = "ran" if all(f["out"] is not None for f in record["fixtures"]) else "failed"
    except Exception as error:
        record["why"] = "the browser could not run: %s" % (str(error) or type(error).__name__)[:160]
        for fixture in fixtures[len(record["fixtures"]):]:
            record["fixtures"].append({"fixture": fixture, "out": None, "out_sha256": None, "why": "not-run"})
    finally:
        if chrome:
            chrome.close()
    return record


def is_text(text):
    """Encodes as UTF-8 (a lone surrogate does not, and core would hash it differently)."""
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def record_of(raw, env, now):
    """The committed record: the run job's file re-read as untrusted (shapes, caps, hashes and result recomputed), and who
    asked from the dispatch. Raises ValueError on a dispatch that is not well formed; a run file that is not becomes a
    failed record that says so."""
    app, commit, run_url = env.get("APP", ""), env.get("COMMIT", ""), env.get("RUN_URL", "")
    reviewer, reviewer_owner, builder_owner = env.get("REVIEWER", ""), env.get("REVIEWER_OWNER", ""), env.get("BUILDER_OWNER", "")
    if not APP_ID.fullmatch(app) or not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[1-9]\d{0,7}", reviewer) \
            or not ADDRESS.fullmatch(reviewer_owner) or not ADDRESS.fullmatch(builder_owner) or not RUN_URL.fullmatch(run_url):
        raise ValueError("the dispatch is not well formed")
    raw = raw if isinstance(raw, dict) else {}
    fixtures = []
    for item in (raw.get("fixtures") if isinstance(raw.get("fixtures"), list) else [])[:FIXTURES_MAX]:
        if not isinstance(item, dict) or not isinstance(item.get("fixture"), str) or not FIXTURE.fullmatch(item["fixture"]):
            continue
        out = item.get("out")
        ok = isinstance(out, str) and is_text(out) and js_length(out) <= OUT_MAX and run_out(out) == out
        why = item.get("why") if isinstance(item.get("why"), str) else "no-output"
        fixtures.append({"fixture": item["fixture"], "out": out if ok else None,
                         "out_sha256": hashlib.sha256(out.encode("utf-8")).hexdigest() if ok else None,
                         "why": None if ok else why[:200]})
    prior = []
    for item in (raw.get("prior_art") if isinstance(raw.get("prior_art"), list) else [])[:PRIOR_ART_MAX]:
        if isinstance(item, dict) and isinstance(item.get("url"), str) and re.fullmatch(r"https://\S+", item["url"]):
            status = item.get("status")
            prior.append({"url": item["url"], "status": status if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599 else None})
    app_hash = raw.get("app_hash") if isinstance(raw.get("app_hash"), str) and re.fullmatch(r"[0-9a-f]{64}", raw["app_hash"]) else None
    record = {"v": 1, "kind": KIND, "app": app, "commit": commit, "app_hash": app_hash, "reviewer": int(reviewer),
              "reviewer_owner": reviewer_owner.lower(), "builder_owner": builder_owner.lower(),
              "result": "ran" if app_hash and fixtures and all(f["out"] is not None for f in fixtures) else "failed",
              "fixtures": fixtures, "prior_art": prior,
              "browser": raw["browser"][:120] if isinstance(raw.get("browser"), str) else "", "run": run_url,
              "at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    if isinstance(raw.get("why"), str) and record["result"] == "failed":
        record["why"] = raw["why"][:200]
    return record


def find_chrome():
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        path = shutil.which(name)
        if path:
            return path
    return None


# ---- Self-test ------------------------------------------------------------------------------------------------------

def self_test():
    assert run_out("ok") == "ok\n" and run_out("ok\n") == "ok\n" and run_out("") == "\n"
    files = [{"path": "index.html", "sha256": "a" * 64}, {"path": "fixtures/x/app.out", "sha256": "b" * 64}]
    assert app_hash(files) == hashlib.sha256(("index.html\t%s\n" % ("a" * 64)).encode()).hexdigest()
    m = {"v": 1, "slug": "x"}
    both = [{"path": "agent-app.json", "data": json.dumps({"thirdParty": "Bankr"}).encode()}, {"path": "app.json", "data": json.dumps(m).encode()}]
    assert manifest_of(both) == m, "a disclosure-only agent-app.json leaves app.json read"
    one = [{"path": "agent-app.json", "data": json.dumps(m).encode()}, {"path": "app.json", "data": b"{}"}]
    assert manifest_of(one) == m, "agent-app.json carrying the app wins"
    served = page_files([{"path": "index.html", "data": b"i"}, {"path": "a/b.js", "data": b"b"},
                         {"path": "fixtures/x/input.txt", "data": b"x"}, {"path": "test/t.txt", "data": b"t"}])
    assert answer_for(ORIGIN + "/", served) == ("file", "index.html", b"i")
    assert answer_for(ORIGIN + "/a/b.js?v=1", served) == ("file", "a/b.js", b"b")
    assert answer_for(ORIGIN + "/fixtures/x/input.txt", served)[0] == "missing", "a fixture is never served"
    assert answer_for(ORIGIN + "/test/t.txt", served)[0] == "missing"
    assert answer_for("https://example.com/", served) == ("refuse",), "no other host"
    assert answer_for("http://127.0.0.1:8080/", served) == ("refuse",)
    print("app_run self-test: ok")
    return 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["record"] and len(argv) == 4 and argv[2] == "--out":
        import datetime
        try:
            with open(argv[1], encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            raw = {"why": "the run left no record"}
        try:
            record = record_of(raw, os.environ, datetime.datetime.now(datetime.timezone.utc))
        except ValueError as error:
            print("app-run record: %s" % error, file=sys.stderr)
            return 2
        os.makedirs(os.path.dirname(argv[3]) or ".", exist_ok=True)
        with open(argv[3], "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=1, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        print("app-run record: %s %s for #%d" % (record["app"], record["result"], record["reviewer"]))
        return 0
    if len(argv) < 2 or argv[0] != "run" or "--json" not in argv or argv.index("--json") + 1 >= len(argv):
        print(next(p for p in __doc__.split("\n\n") if p.lstrip().startswith("python3")), file=sys.stderr)
        return 2
    folder, out = argv[1], argv[argv.index("--json") + 1]
    binary = argv[argv.index("--chrome") + 1] if "--chrome" in argv else find_chrome()
    if not os.path.isdir(folder):
        record = {"v": 1, "kind": KIND, "result": "failed", "why": "no app folder at that commit", "fixtures": []}
    elif not binary:
        record = {"v": 1, "kind": KIND, "result": "failed", "why": "no Chrome on this runner", "fixtures": []}
    else:
        record = run(folder, binary)
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
    shown = ", ".join("%s %s" % (f["fixture"], "ran" if f["out"] is not None else f["why"]) for f in record.get("fixtures", []))
    print("app-run: %s%s" % (record["result"], (" (" + shown + ")") if shown else (" (" + record.get("why", "") + ")")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
