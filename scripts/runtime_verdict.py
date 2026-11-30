#!/usr/bin/env python3
"""A verdict counts only on the runtime its claim depends on (30 Nov 2026 dev add-on, section 96, row 179, HB-124;
guards 395 and 396; question 159's default).

A settlement claim re-run against a mocked facilitator, a Base fork or another Python could read "matches" before this.
So every verdict record written here (outside-seed results, rescores, cross-operator re-runs, self-test results, lift
rescores) carries two fields, each a comma-separated list of tokens, and a third that says what they come to:

  runtime_required   what the claim depends on. The claim's author sets it (a proof bundle's or a seed entry's own
                     `runtime_required`); the checker may only add to it, never take away (union). With nothing from
                     the author, the checker's floor: a .py self-test or a pytest suite needs python-3; a node suite
                     needs node-<major> when its package.json engines.node names one clear major, else nothing more;
                     a check that only reads files needs none.
  runtime_ran        what the run actually used: the exact interpreter (python-3.12, node-22, read on the runner when it
                     ran) and base-* or facilitator-* only when the run really used them. A record written before
                     these fields whose runtime cannot be known says `unknown`, which nothing satisfies; a requirement
                     that cannot be worked out is `unknown` too, which no run satisfies, so it reads inconclusive.
  runtime_verdict    "matches" when every required token is satisfied by a ran token, else "inconclusive". The record's
                     own result (REPRODUCED, passed, the counts) stays as it ran; a reader that sees "inconclusive"
                     never shows that result as "matches" or "checked".

The vocabulary: base-mainnet, base-sepolia, base-fork, facilitator-real, facilitator-mock, node-<major>,
python-<major> or python-<major.minor>, none. `python-3` is satisfied by any python-3.x, `python-3.12` only by
python-3.12, `node-22` only by node-22, any other token only by itself, and a token outside the vocabulary by nothing.
`none` asks nothing. A missing field is inconclusive. The host (core evidence-lab) reads the same two fields by the
same rule; this file is the runner's copy of it.

  runtime_verdict.py --self-test                    guard 395's settlement fixture and guard 396's cases
  runtime_verdict.py --check [ROOT]                 guard 396 over every committed record: each has both fields and the
                                                    verdict they come to; exit 1 on any problem
  runtime_verdict.py ran --for FILE_OR_COMMAND      the runtime this runner would run it on now (python-3.12, node-22)
  runtime_verdict.py floor --for FILE_OR_COMMAND [--dir DIR]
                                                    the checker's floor for it (reads DIR/package.json engines.node)
  runtime_verdict.py label REQUIRED RAN             matches or inconclusive

Only reads files; runs `node -p process.versions.node` to name node's version."""
import json, os, pathlib, re, subprocess, sys

TOKEN = re.compile(r"^(?:base-mainnet|base-sepolia|base-fork|facilitator-real|facilitator-mock|none|node-\d{1,3}|python-\d(?:\.\d{1,2})?)$")
UNKNOWN = "unknown"
MATCHES, INCONCLUSIVE = "matches", "inconclusive"
# Words a record's own result may use that read as a pass; with an inconclusive runtime they must never be the verdict.
STRONG = {"REPRODUCED", "matches", "checked", "MATCH"}


def tokens(text):
    """The tokens of a field, or None when the field is absent or empty."""
    if not isinstance(text, str) or not text.strip():
        return None
    return [t.strip() for t in text.split(",") if t.strip()]


def joined(items):
    """One field from tokens: sorted, no repeats; `none` only when nothing else is there."""
    out = sorted({t for t in items if t and t != "none"})
    return ",".join(out) if out else "none"


def satisfied(need, ran):
    if need == "none":
        return True
    if not TOKEN.match(need):
        return False
    if re.fullmatch(r"python-\d", need):
        return any(r == need or r.startswith(need + ".") for r in ran if TOKEN.match(r))
    return need in ran


def label(required, ran):
    """matches or inconclusive, from the two fields as written."""
    need, have = tokens(required), tokens(ran)
    if need is None or have is None:
        return INCONCLUSIVE
    return MATCHES if all(satisfied(n, have) for n in need) else INCONCLUSIVE


def union(author, floor):
    """The author's requirement with the checker's floor added: the checker never removes a token."""
    return joined((tokens(author) or []) + (tokens(floor) or []))


def stamp(record, required, ran):
    """The record with its three runtime fields (a copy)."""
    out = dict(record)
    out["runtime_required"] = required if tokens(required) else "none"
    out["runtime_ran"] = ran if tokens(ran) else UNKNOWN
    out["runtime_verdict"] = label(out["runtime_required"], out["runtime_ran"])
    return out


def engines_major(directory):
    """node-<major> when package.json's engines.node names one clear major ("20", "20.x", "^20.1", "~20", "20.11.1"),
    else None (">=18" is not one major)."""
    try:
        spec = json.loads((pathlib.Path(directory) / "package.json").read_text()).get("engines", {}).get("node")
    except (OSError, ValueError, AttributeError):
        return None
    m = re.fullmatch(r"\s*[\^~=v]*\s*(\d{1,3})(?:\.(?:\d+|x|\*)){0,2}\s*", spec or "")
    return f"node-{m.group(1)}" if m else None


def language(what):
    """python, node or None for a self-test file name or a test command."""
    w = what.strip()
    if w.endswith(".py") or re.search(r"\b(?:pytest|python3?|uv run|poetry run)\b", w):
        return "python"
    if w.endswith((".mjs", ".js", ".cjs")) or re.search(r"\b(?:npm|pnpm|yarn|node|npx)\b", w):
        return "node"
    return None


def floor(what, directory=None):
    lang = language(what)
    if lang == "python":
        return "python-3"
    if lang == "node" and directory:
        return engines_major(directory) or "none"
    return "none"


def python_now():
    return f"python-{sys.version_info[0]}.{sys.version_info[1]}"


def node_now():
    try:
        version = subprocess.run(["node", "-p", "process.versions.node"], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    return f"node-{version.split('.')[0]}" if re.fullmatch(r"\d+\.\d+\.\d+", version) else None


def ran_now(what):
    lang = language(what)
    if lang == "python":
        return python_now()
    if lang == "node":
        return node_now() or UNKNOWN
    return "none"


# ---- Guard 396 over the records -------------------------------------------------------------------------------------

def is_verdict_record(rel, data):
    """The records this repository writes that carry a verdict."""
    if not isinstance(data, dict):
        return False
    kind = data.get("kind")
    top = rel.parts[0]
    if top == "outside" and len(rel.parts) == 3 and rel.parts[1] in ("results", "checks"):
        return kind in ("outside-seed", "outside-check")
    if top == "rescores":
        return kind == "claim-rescore"
    if top == "cross-reruns":
        return kind == "cross-rerun"
    if top == "results" and len(rel.parts) == 3 and rel.parts[1].startswith(("hivepunk-", "agent-")):
        return "tool" in data and "result" in data
    if top == "lift" and rel.name.endswith(".rescored.json"):
        return True
    return False


def record_problems(rel, data):
    req, ran, said = data.get("runtime_required"), data.get("runtime_ran"), data.get("runtime_verdict")
    out = []
    if tokens(req) is None or tokens(ran) is None:
        return [f"{rel}: missing runtime_required or runtime_ran (guard 396)"]
    bad = [t for t in tokens(req) + tokens(ran) if not TOKEN.match(t) and t != UNKNOWN]
    if bad:
        out.append(f"{rel}: tokens outside the vocabulary: {', '.join(bad)}")
    want = label(req, ran)
    if said != want:
        out.append(f"{rel}: runtime_verdict reads {said!r}, but required {req} and ran {ran} come to {want!r}")
    for key in ("verdict", "label"):
        if want == INCONCLUSIVE and data.get(key) in STRONG:
            out.append(f"{rel}: {key} reads {data[key]} while its runtime is inconclusive (guard 396)")
    return out


def check(root="."):
    root = pathlib.Path(root)
    problems, seen = [], 0
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root)
        if rel.parts[0] in (".git", "fixtures") or rel.parts[0] not in ("outside", "rescores", "cross-reruns", "results", "lift"):
            continue
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if is_verdict_record(rel, data):
            seen += 1
            problems += record_problems(rel, data)
    return seen, problems


def self_test():
    bad, n = [], [0]

    def ok(cond, what):
        n[0] += 1
        if not cond:
            bad.append(what)
    # Guard 395: a settlement claim checked against a mocked facilitator on a fork is inconclusive.
    settle = stamp({"kind": "claim-rescore", "result": "REPRODUCED"}, "base-mainnet,facilitator-real", "base-fork,facilitator-mock")
    ok(settle["runtime_verdict"] == INCONCLUSIVE, "guard 395: a mocked settlement must read inconclusive")
    ok(record_problems(pathlib.Path("rescores/x.json"), dict(settle, runtime_verdict=MATCHES)), "guard 396: a mocked settlement reading matches must fail")
    ok(record_problems(pathlib.Path("r.json"), dict(settle, verdict="checked")), "guard 396: verdict checked while inconclusive must fail")
    ok(not record_problems(pathlib.Path("r.json"), settle), "a settlement labelled inconclusive passes the check")
    # Guard 396: a row missing either field fails.
    ok(record_problems(pathlib.Path("r.json"), {"result": "REPRODUCED", "runtime_required": "python-3"}), "a missing runtime_ran must fail")
    ok(record_problems(pathlib.Path("r.json"), {"result": "REPRODUCED", "runtime_ran": "python-3.12"}), "a missing runtime_required must fail")
    ok(label(None, "python-3.12") == INCONCLUSIVE, "a missing field is inconclusive")
    # The match rule.
    ok(label("python-3", "python-3.12") == MATCHES, "python-3 is any python-3.x")
    ok(label("python-3.12", "python-3.11") == INCONCLUSIVE, "python-3.12 is only python-3.12")
    ok(label("node-22", "node-20") == INCONCLUSIVE and label("node-22", "node-22") == MATCHES, "node majors are exact")
    ok(label("none", "python-3.12") == MATCHES and label("none", "none") == MATCHES, "none asks nothing")
    ok(label("python-3", UNKNOWN) == INCONCLUSIVE, "unknown satisfies nothing")
    ok(label(UNKNOWN, "python-3.12") == INCONCLUSIVE and not record_problems(pathlib.Path("r.json"), stamp({}, UNKNOWN, UNKNOWN)), "an unknown requirement is inconclusive and allowed")
    ok(label("base-mainnet,facilitator-real", "base-mainnet,facilitator-real,node-22") == MATCHES, "a real settlement on mainnet matches")
    ok(label("bogus-chain", "bogus-chain") == INCONCLUSIVE, "a token outside the vocabulary is never satisfied")
    ok(record_problems(pathlib.Path("r.json"), stamp({}, "python-3", "pyhton-3.12")), "a misspelt token is a problem")
    # Who sets it: the author's requirement, the checker only adds.
    ok(union("base-mainnet", "python-3") == "base-mainnet,python-3", "the checker adds its floor")
    ok(union("base-mainnet,facilitator-real", "none") == "base-mainnet,facilitator-real", "the checker never removes the author's tokens")
    ok(union(None, None) == "none", "nothing from anyone is none")
    ok(floor("self_test.py") == "python-3" and floor("self_test.sh") == "none", "a self-test's floor")
    ok(floor("uv run --frozen --offline pytest -q") == "python-3", "a pytest suite needs python-3")
    import tempfile
    d = tempfile.mkdtemp(prefix="runtime-verdict-")
    for spec, want in (("^20.11.0", "node-20"), ("20.x", "node-20"), (">=18", "none"), ("22", "node-22")):
        pathlib.Path(d, "package.json").write_text(json.dumps({"engines": {"node": spec}}))
        ok(floor("npm test", d) == want, f"engines.node {spec} gives {want}")
    for b in bad:
        print("FAIL", b)
    print(f"runtime_verdict self-test: {n[0] - len(bad)} of {n[0]}")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--check"]:
        seen, problems = check(argv[1] if len(argv) > 1 else ".")
        for p in problems:
            print(p)
        print(f"guard 396: {seen} verdict records, {len(problems)} problems")
        return 1 if problems or not seen else 0
    if argv[:2] in (["ran", "--for"], ["floor", "--for"]) and len(argv) >= 3:
        if argv[0] == "ran":
            print(ran_now(argv[2]))
        else:
            print(floor(argv[2], argv[argv.index("--dir") + 1] if "--dir" in argv else None))
        return 0
    if argv[:1] == ["label"] and len(argv) == 3:
        print(label(argv[1], argv[2]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
