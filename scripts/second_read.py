#!/usr/bin/env python3
"""The second-read kit's engine (2 Dec 2026 update, row 209, HB-150). outside/cross-rerun-template.yml runs it on the
re-runner's own public runner, from this repository checked out at a pinned commit (that commit is the parser commit in
the results file). One target a run:

  - a Hive tool: "hivepunk-<n>/prf-...": scripts/verify_claims.py on that proof bundle, 3 times, inside the
    digest-pinned image (it fetches the tool's folder at the bundle's pinned commit, so the network is on);
  - a listed outside entry: "<owner>/<repo>", as outside/seed.json at this commit pins it: cloned at its pinned commit,
    its own install inside the image with the network, then its own test command 3 times inside the image with the
    network off (docker --network none), each capped at 10 minutes; counts from scripts/outside_counts.py and the
    test-quality reading from scripts/test_quality.py.

It writes OUT/hiveos-rerun.json and OUT/logs/run<k>.log: target, commit, image (with its digest), the runner image
version, parser commit, exact command, the 3 runs, their counts, the logs' sha256, the date and the spend (0: a public
GitHub runner). The intake (scripts/cross_rerun_intake.py) reads it through GitHub's API and decides what it counts as.

  second_read.py TARGET --image IMAGE@sha256:... --out DIR
  second_read.py --self-test    the target and record rules, no docker

Runs the target's code only inside the image, with no key and no token."""
import datetime, hashlib, json, os, pathlib, re, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import outside_counts  # noqa: E402
import test_quality  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent.parent
HIVE = re.compile(r"^(hivepunk-[1-9][0-9]{0,5})/(prf-[1-9][0-9]{0,5}-[a-z0-9-]{2,48}-[0-9a-f]{7})$")
OUTSIDE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")
IMAGE = re.compile(r"^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
RUNS = 3
TEST_CAP = 600
INSTALL_CAP = 480


def target_of(target, seed):
    """{"kind": "hive", repo, bundle} or {"kind": "outside", repo, commit, dir, install, test}, or (None, why)."""
    m = HIVE.match(target or "")
    if m:
        return {"kind": "hive", "repo": m.group(1), "bundle": m.group(2)}, None
    if OUTSIDE.match(target or ""):
        entry = next((e for e in seed.get("entries", []) if e.get("repo", "").lower() == target.lower()), None)
        if not entry:
            return None, "not a listed outside entry at this commit of bee-self-test"
        if not re.fullmatch(r"[0-9a-f]{40}", entry.get("commit") or "") or not entry.get("test"):
            return None, "the entry has no pinned commit or test command"
        return {"kind": "outside", "repo": entry["repo"], "commit": entry["commit"], "dir": entry.get("dir") or ".", "install": entry.get("install") or "", "test": entry["test"]}, None
    return None, "not a Hive bundle or a listed outside entry"


def record(t, runs, logs, image, image_version, parser_commit, now, extra=None):
    """The results file: the same shape for both kinds."""
    rec = {"v": 2, "kind": "hiveos-second-read", "target": f"{t['repo']}/{t['bundle']}" if t["kind"] == "hive" else t["repo"], "repo": t["repo"],
           "bundle": t.get("bundle"), "commit": t.get("commit"), "dir": t.get("dir"), "command": t.get("test") or f"python3 scripts/verify_claims.py <{t['repo']}/{t.get('bundle')}>",
           "image": image, "image_version": image_version, "parser_commit": parser_commit, "runs": runs,
           "log_sha256": hashlib.sha256("".join(logs).encode()).hexdigest(), "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "spend": {"usd": 0, "basis": "the re-runner's own public GitHub runner; nothing is paid"}}
    if t["kind"] == "hive":
        results = [r.get("result") for r in runs]
        rec["result"] = results[0] if len(set(results)) == 1 and results[0] in ("REPRODUCED", "DIFFERENT", "UNABLE") else "MIXED"
        rec["observed"] = (runs[0].get("observed") or "")[:200] if runs else ""
        for k in ("runtime_required", "runtime_ran", "commit"):
            if runs and runs[0].get(k):
                rec[k] = runs[0][k]
        rec["quality"] = {"state": "eligible" if rec["result"] == "REPRODUCED" else ("Ran, mixed" if rec["result"] == "MIXED" else "Ran"),
                          "reason": f"{results.count('REPRODUCED')} of {len(results)} runs reproduced"}
    else:
        rec["quality"] = test_quality.classify([{k: r.get(k) for k in ("passed", "failed", "total") if k in r} for r in runs], logs)
    rec.update(extra or {})
    return rec


def _docker(image, args, cmd, cap, net):
    full = ["docker", "run", "--rm"] + (["--network", "none"] if not net else []) + args + [image, "timeout", str(cap), "bash", "-c", cmd]
    try:
        p = subprocess.run(full, capture_output=True, text=True, timeout=cap + 120)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if len(argv) < 5 or "--image" not in argv or "--out" not in argv:
        print(__doc__, file=sys.stderr)
        return 2
    target, image, out = argv[0], argv[argv.index("--image") + 1], pathlib.Path(argv[argv.index("--out") + 1])
    if not IMAGE.match(image):
        print("the image must be pinned by digest", file=sys.stderr)
        return 2
    t, why = target_of(target, json.loads((HERE / "outside" / "seed.json").read_text()))
    if not t:
        print(why, file=sys.stderr)
        return 2
    parser = subprocess.run(["git", "-C", str(HERE), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    version = f"{os.environ.get('ImageOS', 'unknown')} {os.environ.get('ImageVersion', '')}".strip()
    (out / "logs").mkdir(parents=True, exist_ok=True)
    runs, logs = [], []
    if t["kind"] == "hive":
        url = f"https://raw.githubusercontent.com/HivemindOS-Agents/{t['repo']}/main/proofs/{t['bundle']}.json"
        for k in range(1, RUNS + 1):
            code, log = _docker(image, ["-v", f"{HERE}:/kit:ro", "-v", f"{out}:/out", "-w", "/kit"], f"python3 scripts/verify_claims.py '{url}' --json /out/raw{k}.json", TEST_CAP, True)
            try:
                raw = json.loads((out / f"raw{k}.json").read_text())
            except (OSError, ValueError):
                raw = {"result": "UNABLE", "observed": "no result file"}
            runs.append({"result": raw.get("result", "UNABLE"), "observed": str(raw.get("observed") or "")[:200], "exit": code,
                         "commit": raw.get("scorerCommit"), "runtime_required": raw.get("runtimeRequired"), "runtime_ran": raw.get("runtimeRan"),
                         "log_sha256": hashlib.sha256(log.encode()).hexdigest()})
            (out / "logs" / f"run{k}.log").write_text(log)
            logs.append(log)
    else:
        work = pathlib.Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "second-read-src"
        subprocess.run(["git", "init", "-q", str(work)], check=True)
        subprocess.run(["git", "-C", str(work), "fetch", "-q", "--depth", "1", f"https://github.com/{t['repo']}.git", t["commit"]], check=True)
        subprocess.run(["git", "-C", str(work), "checkout", "-q", "FETCH_HEAD"], check=True)
        mount = ["-v", f"{work}:/w", "-w", f"/w/{t['dir']}", "-e", "CI=1"]
        code, log = _docker(image, mount, t["install"] or "true", INSTALL_CAP, True)
        (out / "logs" / "install.log").write_text(log)
        for k in range(1, RUNS + 1):
            code, log = _docker(image, mount, t["test"], TEST_CAP, False)
            c = outside_counts.counts(log, code)
            runs.append({**({k2: c[k2] for k2 in ("passed", "failed", "total")} if c.get("runner") else {}), "runner": c.get("runner"), "exit": code,
                         "skipped": test_quality.skipped(log), "log_sha256": hashlib.sha256(log.encode()).hexdigest()})
            (out / "logs" / f"run{k}.log").write_text(log)
            logs.append(log)
    rec = record(t, runs, logs, image, version, parser, datetime.datetime.now(datetime.timezone.utc))
    (out / "hiveos-rerun.json").write_text(json.dumps(rec, indent=2) + "\n")
    print(json.dumps({k: rec[k] for k in ("target", "commit", "quality", "log_sha256")}))
    return 0


def self_test():
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    seed = {"entries": [{"repo": "acme/tool", "commit": "a" * 40, "dir": ".", "install": "npm ci", "test": "npm test"}]}
    ok(target_of("hivepunk-547/prf-547-demo-tool-0000001", seed)[0] == {"kind": "hive", "repo": "hivepunk-547", "bundle": "prf-547-demo-tool-0000001"}, "a Hive bundle")
    t, _ = target_of("Acme/Tool", seed)
    ok(t and t["commit"] == "a" * 40 and t["test"] == "npm test", f"a listed entry takes its pinned commit and command from the seed: {t}")
    ok(target_of("other/thing", seed)[1] == "not a listed outside entry at this commit of bee-self-test", "an unlisted repository is refused")
    ok(target_of("x; rm -rf /", seed)[0] is None, "anything else is refused")
    now = datetime.datetime(2026, 12, 10, 8, 0, tzinfo=datetime.timezone.utc)
    img = "node:22-bookworm@sha256:" + "7" * 64
    runs = [{"passed": 12, "failed": 0, "total": 12, "skipped": 0, "exit": 0, "log_sha256": "x"}] * 3
    rec = record(t, runs, ["Tests: 12 passed, 12 total"] * 3, img, "ubuntu24 20261130.1", "b" * 40, now)
    need = ("target", "commit", "command", "image", "image_version", "parser_commit", "runs", "log_sha256", "at", "quality", "spend")
    ok(all(rec.get(k) for k in need) and len(rec["runs"]) == 3 and rec["quality"]["state"] == "eligible", f"an outside record carries every field: {rec}")
    h = record({"kind": "hive", "repo": "hivepunk-547", "bundle": "prf-547-demo-tool-0000001"}, [{"result": "REPRODUCED", "commit": "c" * 40}] * 2 + [{"result": "DIFFERENT"}], ["a", "b", "c"], img, "v", "b" * 40, now)
    ok(h["result"] == "MIXED" and h["quality"]["state"] == "Ran, mixed" and h["commit"] == "c" * 40, f"a Hive bundle with differing runs is mixed: {h['result']}")
    ok(IMAGE.match(img) and not IMAGE.match("node:22-bookworm"), "the image must carry its digest")
    for b in bad:
        print("FAIL", b)
    print(f"second_read self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
