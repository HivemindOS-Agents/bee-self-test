#!/usr/bin/env python3
"""The public checker kit (P11, 22 Dec 2026): every fixture suite here, listed in MANIFEST.json, checked by one program.

  run_conformance.py                 checks MANIFEST.json against fixtures/, then runs every suite's own check
  run_conformance.py --suite NAME    one suite (repeat for more)
  run_conformance.py --list          the suites, one a line
  run_conformance.py --json FILE     also writes the result there
  run_conformance.py --self-test     the runner refuses each kind of bad manifest it is for
  run_conformance.py --write         writes each suite's file hashes again after a fixture changed on purpose

Standard library only, no network (every suite's proxy points nowhere), nothing written to the repository. A suite whose
needs are not met (a package, another repository's file) is `skipped` with the reason and is never a pass: the exit code is
0 only when every suite asked for passed, 1 when one failed or the manifest is wrong, 2 when none failed but one was skipped.
"""
import argparse, hashlib, importlib.util, json, os, pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = "hive.checker-kit.v1"
SUITE_SECONDS = 120


def files_of(folder):
    return sorted(p for p in folder.rglob("*") if p.is_file() and "__pycache__" not in p.parts)


def hashes_of(root, name):
    folder = root / "fixtures" / name
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files_of(folder)}


def manifest_problems(root, manifest):
    """What is wrong with the manifest, in words; empty when it describes fixtures/ exactly."""
    problems = []
    if manifest.get("schema") != SCHEMA:
        problems.append(f"schema is not {SCHEMA}")
    canary = manifest.get("canary")
    if not isinstance(canary, str) or len(canary) < 40:
        problems.append("the canary is missing")
    elif canary not in (root / "fixtures" / "CANARY.txt").read_text() if (root / "fixtures" / "CANARY.txt").exists() else True:
        problems.append("fixtures/CANARY.txt does not hold the manifest's canary")
    suites = manifest.get("suites") or {}
    here = {p.name for p in (root / "fixtures").iterdir() if p.is_dir()}
    problems += [f"{name}: a suite in fixtures/ that the manifest does not list" for name in sorted(here - set(suites))]
    problems += [f"{name}: listed, and not in fixtures/" for name in sorted(set(suites) - here)]
    for name in sorted(here & set(suites)):
        suite, now = suites[name], hashes_of(root, name)
        kept = suite.get("files") or {}
        problems += [f"{name}/{f}: changed since the manifest" for f in sorted(kept) if f in now and now[f] != kept[f]]
        problems += [f"{name}/{f}: listed, and gone" for f in sorted(set(kept) - set(now))]
        problems += [f"{name}/{f}: not listed" for f in sorted(set(now) - set(kept))]
        problems += [f"{name}/{f}: a known-bad fixture that is not in the suite" for f in suite.get("known_bad", []) if f not in now]
        if not suite.get("command") and not suite.get("needs", {}).get("repository"):
            problems.append(f"{name}: no command")
    return problems


def unmet(suite):
    needs = suite.get("needs") or {}
    if needs.get("repository"):
        return f"needs {needs['repository']}"
    missing = [f"{module} ({pin})" for module, pin in (needs.get("python") or {}).items() if importlib.util.find_spec(module) is None]
    if missing:
        return "needs the Python package " + ", ".join(missing)
    missing = [tool for tool in needs.get("tools", []) if not shutil.which(tool)]
    return "needs " + ", ".join(missing) if missing else None


def run_suite(root, suite):
    why = unmet(suite)
    if why:
        return {"result": "skipped", "why": why}
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower() and "token" not in k.lower()}
    env.update(PYTHONDONTWRITEBYTECODE="1", HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9", http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9")
    command = [sys.executable if part == "python3" else part for part in suite["command"]]
    try:
        ran = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=SUITE_SECONDS)
    except subprocess.TimeoutExpired:
        return {"result": "failed", "why": f"no end after {SUITE_SECONDS} s"}
    if ran.returncode == 0:
        return {"result": "passed"}
    said = (ran.stdout + ran.stderr).strip().splitlines()
    return {"result": "failed", "why": f"exit {ran.returncode}: {said[-1][:300] if said else 'nothing said'}"}


def conform(root, manifest, names=None):
    problems = manifest_problems(root, manifest)
    if problems:
        return {"schema": SCHEMA, "manifest": "wrong", "problems": problems, "suites": {}}, 1
    wanted = names or sorted(manifest["suites"])
    unknown = [n for n in wanted if n not in manifest["suites"]]
    if unknown:
        return {"schema": SCHEMA, "manifest": "right", "problems": [f"{n}: no such suite" for n in unknown], "suites": {}}, 1
    suites = {name: run_suite(root, manifest["suites"][name]) for name in wanted}
    changed = manifest_problems(root, manifest)
    results = [s["result"] for s in suites.values()]
    code = 1 if "failed" in results or changed else 2 if "skipped" in results else 0
    return {"schema": SCHEMA, "manifest": "right", "problems": [f"after the run: {p}" for p in changed],
            "counts": {k: results.count(k) for k in ("passed", "failed", "skipped")}, "suites": suites}, code


def self_test():
    """A small kit that passes, then each way one can be wrong: the runner must refuse every one of them."""
    ok = [sys.executable, "-c", "pass"]
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        canary = "CHECKER-KIT-CANARY 00000000-0000-0000-0000-000000000000"
        (root / "fixtures" / "one").mkdir(parents=True)
        (root / "fixtures" / "CANARY.txt").write_text(canary + "\n")
        (root / "fixtures" / "one" / "bad.json").write_text("{}")

        def kit(**suite):
            return {"schema": SCHEMA, "canary": canary, "suites": {"one": {"command": ok, "known_bad": ["bad.json"], "files": hashes_of(root, "one"), **suite}}}

        cases = [("a right kit", kit(), 0), ("a changed fixture", kit(files={"bad.json": "0" * 64}), 1), ("a fixture not listed", kit(files={}), 1),
                 ("a known-bad fixture that is gone", kit(known_bad=["worse.json"]), 1), ("a suite not listed", {**kit(), "suites": {}}, 1),
                 ("a suite that is gone", {**kit(), "suites": {**kit()["suites"], "two": kit()["suites"]["one"]}}, 1), ("no canary", {**kit(), "canary": ""}, 1),
                 ("another canary", {**kit(), "canary": canary.replace("0", "1")}, 1), ("a check that fails", kit(command=[sys.executable, "-c", "raise SystemExit(3)"]), 1),
                 ("a check that rewrites its fixture", kit(command=[sys.executable, "-c", "open('fixtures/one/bad.json','w').write('[]')"]), 1),
                 ("a need that is not met", kit(needs={"python": {"no_such_package": "no-such-package==1"}}), 2)]
        for what, manifest, want in cases:
            (root / "fixtures" / "one" / "bad.json").write_text("{}")
            _, got = conform(root, manifest)
            if got != want:
                print(f"FAIL {what}: exit {got}, wanted {want}")
                return 1
    print(f"self-test passed: {len(cases)} kits, {len(cases) - 1} of them refused or skipped")
    return 0


def main(argv):
    p = argparse.ArgumentParser(description="Runs the public checker kit listed in MANIFEST.json.")
    p.add_argument("--suite", action="append")
    p.add_argument("--json")
    for flag in ("--list", "--write", "--self-test"):
        p.add_argument(flag, action="store_true")
    a = p.parse_args(argv)
    if a.self_test:
        return self_test()
    path = ROOT / "MANIFEST.json"
    manifest = json.loads(path.read_text())
    if a.list:
        print("\n".join(f"{name}: {suite['about']}" for name, suite in sorted(manifest["suites"].items())))
        return 0
    if a.write:
        for name in sorted(p.name for p in (ROOT / "fixtures").iterdir() if p.is_dir()):
            manifest["suites"].setdefault(name, {"about": "", "known_bad": []})["files"] = hashes_of(ROOT, name)
        path.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n")
        return 0
    report, code = conform(ROOT, manifest, a.suite)
    for name, one in report["suites"].items():
        print(f"{one['result']:8}{name}" + (f"  ({one['why']})" if one.get("why") else ""))
    print("\n".join(report["problems"]) or f"{report['counts']['passed']} passed, {report['counts']['failed']} failed, {report['counts']['skipped']} skipped")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(report, indent=1) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
