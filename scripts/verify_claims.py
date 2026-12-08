#!/usr/bin/env python3
"""Re-runs one HivemindOS agent claim from its proof bundle and says whether it still holds (Based Elnen's proof and
trust pack, 2026-11-14, item 2). A bundle (proofs/<id>.json in the agent's repository) pins a tool's self-test to the
commit the runner tested and the file's sha256 there, and says what the run came to: passed or failed, and the check
count when it printed "Results: N/M checks passed".

  verify_claims.py BUNDLE [--json OUT]        BUNDLE is a path or an https URL on github.com/githubusercontent.com
  verify_claims.py --fixtures DIR             the regression cases: DIR/<case>/bundle.json run against DIR/<case>/root,
                                              which must come out as the case's name says

It fetches only the tool's folder at the pinned commit, checks the self-test file is the pinned one, runs it as the
runner does (no token, a clean environment, four minutes), and prints one of:

  REPRODUCED  the run came to the same result and the same count        exit 0
  DIFFERENT   it ran, and came to something else                        exit 1
  UNABLE      it could not be run as claimed (no commit, another file,  exit 2
              no interpreter, a timeout): never a pass

N-07 of the 7 Dec 2026 dev update (Enclaus's condition-first pattern): before the first run the record states its pass
condition (`condition`, `condition_at`); the self-test then runs twice on the pinned commit (`commit`), in one checkout
in this one job (`sandbox`), run by the host with no agent funds (`paid_by: "host"`), each run kept in `runs`. Both
runs REPRODUCED is REPRODUCED; runs that disagree are a fail, DIFFERENT, saying so. The HiveOS Evidence Lab judges these
fields by its two-run rule (hivemindos-core hivemind-os/src/shared/hive/core/evidence-lab-labels.ts evidenceLabTwoRuns);
lab_fields gives them in that shape, checked, for the rescore record.

The tool's code is run. Run this where that is safe, as the runner does: a job with no permissions and no secrets."""
import datetime, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import runtime_verdict  # noqa: E402

COUNT = re.compile(r"^Results: (\d{1,6})/(\d{1,6}) checks passed\s*$")
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
PATH = re.compile(r"^tools/([a-z0-9][a-z0-9-]{1,47})/(self_test\.(?:py|mjs|sh))$")
URL = re.compile(r"^https://(?:github\.com|raw\.githubusercontent\.com)/[^\s\"<>]{1,300}$")
RUNS = {"self_test.py": ["python3", "self_test.py"], "self_test.mjs": ["node", "self_test.mjs"], "self_test.sh": ["bash", "self_test.sh"]}
TIMEOUT = 240
# HB-081 (4 Dec 2026 leftover rows): the only names the tool's environment may hold. A run whose environment holds
# anything else is not a clean run, and its record says so (cleanEnv false), so its handoff never closes.
CLEAN_ENV_KEYS = ("PATH", "HOME", "LANG", "PYTHONDONTWRITEBYTECODE")
SECRET_LIKE = re.compile(r"(?:gh[pousr]_|github_pat_|sk-|xox[abp]-|-----BEGIN)", re.I)

def clean_env(env: dict) -> bool:
    """Whether a tool's environment held only CLEAN_ENV_KEYS and no value that looks like a token."""
    return set(env) <= set(CLEAN_ENV_KEYS) and not any(SECRET_LIKE.search(str(v)) for v in env.values())

def file_sha256(root: pathlib.Path, path: str) -> str | None:
    """The sha256 of the file at that path, or None when there is none: the file the run used, as the record says."""
    file = root / path
    return hashlib.sha256(file.read_bytes()).hexdigest() if file.is_file() else None

class Unable(Exception):
    pass

def load(where: str) -> dict:
    if where.startswith("https://"):
        if not URL.match(where):
            raise Unable("a bundle is read only from github.com or raw.githubusercontent.com")
        try:
            with urllib.request.urlopen(urllib.request.Request(where, headers={"user-agent": "bee-self-test-verify-claims"}), timeout=20) as answer:
                text = answer.read(200_000).decode("utf-8")
        except Exception as error:
            raise Unable(f"the bundle could not be read ({type(error).__name__})")
    else:
        text = pathlib.Path(where).read_text(encoding="utf-8")
    try:
        bundle = json.loads(text)
    except ValueError:
        raise Unable("the bundle is not JSON")
    if not isinstance(bundle, dict) or bundle.get("kind") != "claim-proof":
        raise Unable("not a claim-proof bundle")
    return bundle

def pinned(bundle: dict) -> tuple[str, str, str, str, str]:
    scorer = bundle.get("scorer") or {}
    repo, path, commit, sha256 = scorer.get("repo"), scorer.get("path"), scorer.get("commit"), scorer.get("sha256")
    if not (isinstance(repo, str) and REPO.match(repo)):
        raise Unable("the bundle names no repository")
    match = PATH.match(path) if isinstance(path, str) else None
    if not match:
        raise Unable("the bundle's scorer is not a tool's self-test file")
    if not (isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise Unable("the bundle pins no commit")
    if not (isinstance(sha256, str) and re.fullmatch(r"[0-9a-f]{64}", sha256)):
        raise Unable("the bundle pins no file hash")
    return repo, path, commit, sha256, match.group(1)

def expected(bundle: dict) -> tuple[str, int | None, int | None]:
    want = bundle.get("expected") or {}
    result = want.get("result")
    if result not in ("passed", "failed"):
        raise Unable("the bundle claims no result")
    passed, total = want.get("checksPassed"), want.get("checksTotal")
    if (passed is None) != (total is None) or (passed is not None and not (isinstance(passed, int) and isinstance(total, int))):
        raise Unable("the bundle's count is incomplete")
    return result, passed, total

def fetch(repo: str, commit: str, tool: str, into: pathlib.Path) -> pathlib.Path:
    git = ["git", "-c", "advice.detachedHead=false", "-C", str(into)]
    steps = [
        ["git", "init", "--quiet", str(into)],
        git + ["remote", "add", "origin", f"https://github.com/{repo}.git"],
        git + ["sparse-checkout", "set", f"tools/{tool}"],
        git + ["fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", commit],
        git + ["checkout", "--quiet", "FETCH_HEAD"],
    ]
    for step in steps:
        try:
            done = subprocess.run(step, capture_output=True, text=True, timeout=120, env={"PATH": os.environ.get("PATH", ""), "HOME": str(into), "GIT_TERMINAL_PROMPT": "0"})
        except subprocess.TimeoutExpired:
            raise Unable("fetching the commit timed out")
        if done.returncode != 0:
            raise Unable(f"{repo} at {commit[:7]} could not be fetched")
    return into

def run(root: pathlib.Path, path: str, sha256: str, seen: dict | None = None) -> tuple[str, int | None, int | None]:
    file = root / path
    if not file.is_file():
        raise Unable("the pinned self-test file is not at that commit")
    if hashlib.sha256(file.read_bytes()).hexdigest() != sha256:
        raise Unable("the self-test file at that commit is not the one the bundle pins")
    command = RUNS[file.name]
    if not shutil.which(command[0]):
        raise Unable(f"{command[0]} is not installed here")
    home = tempfile.mkdtemp(prefix="verify-claims-home-")
    # A clean environment: nothing of the caller's (no token, no CI variables) reaches the tool.
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    if seen is not None:
        seen["cleanEnv"] = clean_env(env)
    try:
        done = subprocess.run(command, cwd=file.parent, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise Unable(f"the self-test ran past {TIMEOUT} s")
    finally:
        shutil.rmtree(home, ignore_errors=True)
    lines = done.stdout.decode("utf-8", "replace").replace("\r", "").splitlines()
    passed = total = None
    for line in reversed(lines):
        match = COUNT.match(line.strip())
        if match and 0 < int(match.group(2)) and int(match.group(1)) <= int(match.group(2)):
            passed, total = int(match.group(1)), int(match.group(2))
            break
    return ("passed" if done.returncode == 0 else "failed"), passed, total

def said(result: str, passed: int | None, total: int | None) -> str:
    return f"{result}, {passed}/{total}" if total is not None else f"{result}, no count line"

# ---- N-07: the condition first, two runs, a disagreement fails ------------------------------------------------------

RUNS_EACH = 2
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
WORDS = re.compile(r"^[A-Za-z0-9 ,./:()_'-]{1,300}$")
SANDBOX = re.compile(r"^[A-Za-z0-9:._-]{1,120}$")

def stamp() -> str:
    """UTC now to the millisecond, so a condition stated just before its first run reads as before it."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def sandbox() -> str:
    """This job: on GitHub Actions its run, attempt and job (one machine, one checkout for both runs); elsewhere this
    process."""
    run, attempt, job = os.environ.get("GITHUB_RUN_ID", ""), os.environ.get("GITHUB_RUN_ATTEMPT", "1"), os.environ.get("GITHUB_JOB", "")
    if re.fullmatch(r"[0-9]{1,20}", run) and re.fullmatch(r"[0-9]{1,6}", attempt) and re.fullmatch(r"[A-Za-z0-9_-]{1,60}", job):
        return f"github-actions:{run}:{attempt}:{job}"
    return f"local:{os.getpid()}"

def condition(commit: str, path: str, sha256: str, want: tuple[str, int | None, int | None]) -> str:
    count = f", {want[1]}/{want[2]} checks" if want[2] is not None else ""
    return (f"REPRODUCED at {commit[:12]}: {path} (sha256 {sha256[:12]}) comes to {want[0]}{count}, "
            f"the same on both of {RUNS_EACH} runs in one sandbox, run by the host with no agent funds")

def twice(root: pathlib.Path, path: str, sha256: str, commit: str, want: tuple, seen: dict) -> list[dict]:
    """The self-test run RUNS_EACH times in the same checkout, each run kept as the Lab reads it."""
    box, runs = sandbox(), []
    for n in range(1, RUNS_EACH + 1):
        started = stamp()
        try:
            got = run(root, path, sha256, seen)
            outcome, observed = ("REPRODUCED" if got == want else "DIFFERENT"), said(*got)
        except Unable as why:
            outcome, observed = "UNABLE", str(why)
        runs.append({"n": n, "commit": commit, "sandbox": box, "paid_by": "host", "started_at": started,
                     "result": "pass" if outcome == "REPRODUCED" else "fail", "outcome": outcome, "observed": observed[:200]})
    return runs

def settle(runs: list[dict]) -> tuple[str, str]:
    """The record's result from its runs: the same outcome twice is that outcome; a disagreement is a fail."""
    outcomes = {r["outcome"] for r in runs}
    if len(outcomes) == 1:
        seen = list(dict.fromkeys(r["observed"] for r in runs))
        return runs[0]["outcome"], ", then ".join(seen)
    return "DIFFERENT", "the two runs disagree, so it fails: " + ", then ".join(r["observed"] for r in runs)

def lab_fields(out: dict) -> dict:
    """The two-run fields of a run's output, each checked, for the rescore record: condition, condition_at, commit and
    runs. Anything malformed gives none of them, which the Lab reads as not two runs yet, never a pass."""
    try:
        # A run that could not start (the commit could not be fetched) keeps its stated condition with no runs.
        cond, at, commit, runs = out.get("condition"), out.get("condition_at"), out.get("commit"), out.get("runs", [])
        if not (isinstance(cond, str) and WORDS.match(cond) and isinstance(at, str) and STAMP.match(at)
                and isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit) and isinstance(runs, list) and len(runs) <= RUNS_EACH):
            return {}
        kept = []
        for n, r in enumerate(runs, 1):
            if not (isinstance(r, dict) and r.get("n") == n and r.get("commit") == commit and isinstance(r.get("sandbox"), str) and SANDBOX.match(r["sandbox"])
                    and r.get("paid_by") == "host" and isinstance(r.get("started_at"), str) and STAMP.match(r["started_at"])
                    and r.get("result") in ("pass", "fail") and r.get("outcome") in ("REPRODUCED", "DIFFERENT", "UNABLE")
                    and (r["result"] == "pass") == (r["outcome"] == "REPRODUCED")):
                return {}
            observed = re.sub(r"[^A-Za-z0-9 ,./:()'-]", "", str(r.get("observed") or ""))[:200]
            kept.append({k: r[k] for k in ("n", "commit", "sandbox", "paid_by", "started_at", "result", "outcome")} | {"observed": observed})
        return {"condition": cond, "condition_at": at, "commit": commit, "runs": kept}
    except (AttributeError, TypeError):
        return {}

def verify(bundle: dict, root: pathlib.Path | None = None) -> dict:
    out = {"v": 1, "kind": "claim-rescore-run", "bundle": bundle.get("id"), "claim": (bundle.get("claim") or {}).get("text"), "result": "UNABLE", "observed": ""}
    try:
        repo, path, commit, sha256, tool = pinned(bundle)
        out["scorerCommit"] = commit
        # Row 179: the runtime the claim needs (the bundle author's runtime_required, with the checker's floor added,
        # never taken away) and the one this runner runs it on (scripts/runtime_verdict.py).
        out["runtimeRequired"] = runtime_verdict.union(bundle.get("runtime_required"), runtime_verdict.floor(path))
        out["runtimeRan"] = runtime_verdict.ran_now(path)
        # Guard 280 (row 116): the eval set's hash and when it was sealed, both from the bundle written before any re-run.
        out["setSha256"] = sha256
        if isinstance(bundle.get("at"), str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", bundle["at"]):
            out["sealedAt"] = bundle["at"]
        want = expected(bundle)
        # N-07: the pass condition, stated before anything is fetched or run.
        out["commit"] = commit
        out["condition"], out["condition_at"] = condition(commit, path, sha256, want), stamp()
        if root is None:
            print(f"condition {out['condition']} (stated {out['condition_at']})", file=sys.stderr, flush=True)
        # HB-081: the sha256 of the file it ran (or found) and whether the run's environment was clean, so the agents
        # service's requirement ledger can check the bundle's last two lines (pinned-file, clean-env).
        seen: dict = {}
        if root is None:
            with tempfile.TemporaryDirectory(prefix="verify-claims-") as work:
                fetched = fetch(repo, commit, tool, pathlib.Path(work) / "repo")
                out["scorerSha256"] = file_sha256(fetched, path)
                out["runs"] = twice(fetched, path, sha256, commit, want, seen)
        else:
            out["scorerSha256"] = file_sha256(root, path)
            out["runs"] = twice(root, path, sha256, commit, want, seen)
        if "cleanEnv" in seen:
            out["cleanEnv"] = seen["cleanEnv"]
        out["result"], out["observed"] = settle(out["runs"])
    except Unable as why:
        out["observed"] = str(why)
    return out

CODES = {"REPRODUCED": 0, "DIFFERENT": 1, "UNABLE": 2}

# A fixture case's folder is named for its result; `disagree` passes once and fails once, which is DIFFERENT.
CASE_RESULT = {"disagree": "DIFFERENT"}

def two_run_problems(got: dict) -> list[str]:
    """What keeps a run's output from the Lab's two-run shape (N-07): its condition stated before the first run, two
    runs at the pinned commit in one sandbox, host-paid, and a disagreement never REPRODUCED."""
    lab, out = lab_fields(got), []
    if not lab:
        return ["its two-run fields are missing or malformed"]
    runs = lab["runs"]
    if len(runs) != RUNS_EACH:
        out.append(f"{len(runs)} runs, not {RUNS_EACH}")
    if runs and lab["condition_at"] > min(r["started_at"] for r in runs):
        out.append("its condition was stated after its first run")
    if len({r["sandbox"] for r in runs}) != 1:
        out.append("its runs were not in one sandbox")
    if len({r["result"] for r in runs}) > 1 and got.get("result") != "DIFFERENT":
        out.append("its runs disagree and it is not a fail")
    if got.get("result") == "REPRODUCED" and any(r["result"] != "pass" for r in runs):
        out.append("REPRODUCED without two passing runs")
    return out

def fixtures(folder: pathlib.Path) -> int:
    bad = 0
    for case in sorted(p for p in folder.iterdir() if p.is_dir()):
        want = CASE_RESULT.get(case.name, case.name.upper())
        bundle = load(str(case / "bundle.json"))
        # Run on a copy: a self-test may write beside itself, and the second run must find what the first left.
        with tempfile.TemporaryDirectory(prefix="verify-claims-case-") as work:
            shutil.copytree(case / "root", pathlib.Path(work) / "root")
            got = verify(bundle, pathlib.Path(work) / "root")
        ok = got["result"] == want
        problems = two_run_problems(got)
        if problems:
            ok = False
            print(f"     {case.name}: {'; '.join(problems)}")
        # HB-081: a run that ran says which file it ran and that its environment was clean.
        if want in ("REPRODUCED", "DIFFERENT"):
            ok = ok and got.get("scorerSha256") == bundle["scorer"]["sha256"] and got.get("cleanEnv") is True
        if not clean_env({"PATH": "/usr/bin", "HOME": "/tmp"}) or clean_env({"PATH": "/usr/bin", "GH_TOKEN": "x"}) or clean_env({"PATH": "/usr/bin", "HOME": "ghp_abc"}):
            ok = False
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case.name}: {got['result']} ({got['observed']}; file {str(got.get('scorerSha256'))[:12]}, clean env {got.get('cleanEnv')})")
    return 1 if bad else 0

def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--fixtures":
        return fixtures(pathlib.Path(argv[1]))
    if not argv or argv[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    write = argv[argv.index("--json") + 1] if "--json" in argv and argv.index("--json") + 1 < len(argv) else None
    try:
        bundle = load(argv[0])
    except Unable as why:
        bundle, out = {}, {"v": 1, "kind": "claim-rescore-run", "bundle": None, "claim": None, "result": "UNABLE", "observed": str(why)}
    else:
        out = verify(bundle)
    out["exit"] = CODES[out["result"]]
    print(f"bundle   {out['bundle']}\nclaim    {out['claim']}\nobserved {out['observed']}\nresult   {out['result']}")
    if write:
        pathlib.Path(write).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return out["exit"]

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
