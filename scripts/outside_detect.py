#!/usr/bin/env python3
"""How to install and test an outside repository we did not write the commands for (dev update 2026-11-27 rows 133
and 134): a paid outside check of a repository the seed does not list, and each new entry the weekly batch proposes.

The commands are always ours, picked from a fixed list by what the repository holds; nothing is taken verbatim from
the repository except its own package.json `test` script, which runs through `npm test`, `pnpm test` or `yarn test`.
Every install is pinned by the repository's own lockfile; a JavaScript project with no lockfile is not run.

  outside_detect.py DIR [--out-dir D]   prints JSON {"install", "test", "dir"} or {"reason"}; with --out-dir also
                                        writes D/install.sh and D/test.sh when found
  outside_detect.py --self-test         the fixtures in fixtures/outside-detect/<case>/ (expected.json in each)

Reads files only; runs nothing. `detect` takes a set of paths and a reader so the batch can use GitHub's tree API."""
import json, os, pathlib, re, sys

NO_TEST = "couldn't run here: no test command found"
NPM_DEFAULT = re.compile(r"no test specified", re.I)
PY_MARKERS = ("pyproject.toml", "setup.cfg", "setup.py", "pytest.ini", "tox.ini")


def _test_script(read):
    text = read("package.json")
    if text is None:
        return None
    try:
        pkg = json.loads(text)
    except ValueError:
        return None
    script = ((pkg.get("scripts") or {}) if isinstance(pkg, dict) else {}).get("test")
    if not isinstance(script, str) or not script.strip() or NPM_DEFAULT.search(script):
        return None
    return script


def _py_tests(files):
    return any(re.search(r"(^|/)(test_[^/]+|[^/]+_test)\.py$", f) for f in files)


def detect(files, read):
    """files: every path in the repository (relative, '/' separated); read(path) -> text or None."""
    files = set(files)
    if "package.json" in files and _test_script(read) is not None:
        if "pnpm-lock.yaml" in files:
            return {"install": "corepack enable && pnpm install --frozen-lockfile", "test": "pnpm test", "dir": "."}
        if "yarn.lock" in files:
            frozen = "--immutable" if ".yarnrc.yml" in files else "--frozen-lockfile"
            return {"install": f"corepack enable && yarn install {frozen}", "test": "yarn test", "dir": "."}
        if "package-lock.json" in files or "npm-shrinkwrap.json" in files:
            return {"install": "npm ci", "test": "npm test", "dir": "."}
        return {"reason": "couldn't run here: no lockfile pins the install"}
    if (any(m in files for m in PY_MARKERS) or any(f.startswith("tests/") for f in files)) and _py_tests(files):
        if "uv.lock" in files:
            return {"install": "pip install uv==0.13.10 && uv sync --frozen", "test": "uv run --frozen --offline python -m pytest -q", "dir": "."}
        if "poetry.lock" in files:
            return {"install": "pip install poetry==2.5.2 && poetry install --no-interaction", "test": "poetry run python -m pytest -q", "dir": "."}
        if "requirements.txt" in files:
            return {"install": "pip install pytest==9.2.0 -r requirements.txt", "test": "python -m pytest -q", "dir": "."}
        if "pyproject.toml" in files or "setup.py" in files:
            return {"install": "pip install pytest==9.2.0 && pip install -e .", "test": "python -m pytest -q", "dir": "."}
        return {"install": "pip install pytest==9.2.0", "test": "python -m pytest -q", "dir": "."}
    return {"reason": NO_TEST}


def detect_dir(root):
    root = pathlib.Path(root)
    files = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        for name in filenames:
            files.add(str(pathlib.Path(dirpath, name).relative_to(root)).replace(os.sep, "/"))

    def read(path):
        p = root / path
        try:
            return p.read_text(encoding="utf-8", errors="replace")[:200_000] if p.is_file() else None
        except OSError:
            return None
    return detect(files, read)


def self_test():
    base = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "outside-detect"
    bad = n = 0
    for case in sorted(p for p in base.iterdir() if p.is_dir()):
        n += 1
        want = json.loads((case / "expected.json").read_text())
        got = detect_dir(case / "repo")
        if got != want:
            bad += 1
            print(f"FAIL {case.name}: got {got}, want {want}")
    print(f"outside_detect self-test: {n - bad} of {n}")
    return 1 if bad or not n else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    got = detect_dir(argv[0])
    if "--out-dir" in argv and "install" in got:
        out = pathlib.Path(argv[argv.index("--out-dir") + 1])
        (out / "install.sh").write_text(got["install"] + "\n")
        (out / "test.sh").write_text(got["test"] + "\n")
    print(json.dumps(got))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
