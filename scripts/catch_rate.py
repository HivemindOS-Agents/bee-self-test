#!/usr/bin/env python3
"""HB-077 (Elnan's 4 Dec 2026 leftover rows): the proof catch rate. A small, unannounced share of rescores also re-run
one known-bad bundle through the same check (scripts/verify_claims.py), and the published figure is how many of them
the check refused, with a Wilson 95% lower bound. A bare rate ("3 of 3, 100%") is never published.

The known-bad kinds, built here from fixtures/catch-rate/ (this repository's own fixture tool, never an agent's code):

  stale-source    the bundle pins an older copy of the self-test file than the one at its commit  -> must be UNABLE
  failed-verdict  the bundle claims "passed, 3/3" for a tool whose self-test fails 2/3            -> must be DIFFERENT
  dead-url        the bundle is read from an address that answers 404                             -> must be UNABLE

Caught means the check did not say REPRODUCED. Which rescore gets a seeded bundle, and which kind, comes from the
sha256 of the run id and the real bundle id (SHARE of runs, about one in eight), so nobody can tell beforehand.

Seeded bundles are internal: their records are written to reports/catch-rate/seeded/, never to rescores/, their ids
start with "prf-0-seeded-" (agent 0 is no agent), and they are never listed as any agent's work. The published figure,
reports/catch-rate.json, is recomputed from every seeded record on each run that writes one, and checked equal to that
recompute by host-checks (--check) on every push.

    python3 scripts/catch_rate.py --self-test
    python3 scripts/catch_rate.py --seed RUN_ID BUNDLE_ID [--json OUT] [--force KIND]   # nothing when not picked
    python3 scripts/catch_rate.py --record SEED_JSON RUN_URL                           # writes the record and the figure
    python3 scripts/catch_rate.py --check                                              # the figure equals its recompute

Exit 0: fine. 1: a check failed. 2: unusable input.
"""
import datetime
import hashlib
import json
import math
import os
import pathlib
import re
import sys
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_claims  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "fixtures" / "catch-rate"
SEEDED_DIR = ROOT / "reports" / "catch-rate" / "seeded"
FIGURE = ROOT / "reports" / "catch-rate.json"
KINDS = ("stale-source", "failed-verdict", "dead-url")
SHARE = 1 / 8
Z95 = 1.959963984540054
TOOL_PATH = "tools/catch-demo/self_test.py"
DEAD_URL = "https://raw.githubusercontent.com/HivemindOS-Agents/bee-self-test/main/fixtures/catch-rate/gone/{nonce}.json"
SEEDED_ID = re.compile(r"^prf-0-seeded-[a-z-]{3,20}-[0-9a-f]{7}$")


def wilson_lower(caught, seeded, z=Z95):
    """The Wilson score interval's lower bound for caught of seeded, or None when nothing was seeded."""
    if not seeded:
        return None
    p = caught / seeded
    denominator = 1 + z * z / seeded
    centre = p + z * z / (2 * seeded)
    margin = z * math.sqrt(p * (1 - p) / seeded + z * z / (4 * seeded * seeded))
    return max(0.0, (centre - margin) / denominator)


def pick(run_id, bundle):
    """The kind to seed into this rescore, or None (most runs)."""
    digest = hashlib.sha256(f"catch-rate|{run_id}|{bundle}".encode()).hexdigest()
    if int(digest[:8], 16) >= SHARE * 2 ** 32:
        return None
    return KINDS[int(digest[8:16], 16) % len(KINDS)]


def bundle_for(kind, nonce):
    """A known-bad claim-proof bundle of that kind."""
    current = (FIXTURE / "root" / TOOL_PATH).read_bytes()
    stale = (FIXTURE / "stale_self_test.py").read_bytes()
    pinned = hashlib.sha256(stale if kind == "stale-source" else current).hexdigest()
    claimed = {"result": "passed", "checksPassed": 3, "checksTotal": 3} if kind == "failed-verdict" else {"result": "failed", "checksPassed": 2, "checksTotal": 3}
    if kind == "stale-source":
        claimed = {"result": "passed", "checksPassed": 2, "checksTotal": 2}
    return {"v": 1, "kind": "claim-proof", "id": f"prf-0-seeded-{kind}-{nonce[:7]}", "agent": "0", "internal": True,
            "owner": "0x0000000000000000000000000000000000000000", "role": "builder", "at": "2026-12-05T00:00:00Z",
            "claim": {"text": "known-bad bundle seeded by bee-self-test (HB-077)", **claimed}, "artifact": "tools/catch-demo",
            "scorer": {"repo": "HivemindOS-Agents/bee-self-test", "path": TOOL_PATH, "commit": "0" * 40, "sha256": pinned},
            "expected": claimed, "command": "cd tools/catch-demo && python3 self_test.py", "repro": "pending", "peer": None}


def run_kind(kind, nonce, opener=None):
    """Re-runs one seeded bundle through verify_claims, as a rescore does. `opener` replaces urllib's urlopen (tests)."""
    if kind == "dead-url":
        url = DEAD_URL.format(nonce=nonce[:16])
        saved = verify_claims.urllib.request.urlopen
        if opener:
            verify_claims.urllib.request.urlopen = opener
        try:
            try:
                bundle = verify_claims.load(url)
            except verify_claims.Unable as why:
                return {"result": "UNABLE", "observed": str(why)}
            return verify_claims.verify(bundle, FIXTURE / "root")
        finally:
            verify_claims.urllib.request.urlopen = saved
    return verify_claims.verify(bundle_for(kind, nonce), FIXTURE / "root")


def seed(run_id, bundle, force=None, opener=None):
    """The seeded run's outcome, or None when this run is not picked."""
    kind = force or pick(run_id, bundle)
    if kind is None:
        return None
    nonce = hashlib.sha256(f"{run_id}|{bundle}|{kind}".encode()).hexdigest()
    got = run_kind(kind, nonce, opener)
    result = got.get("result") if got.get("result") in ("REPRODUCED", "DIFFERENT", "UNABLE") else "UNABLE"
    return {"seeded": kind, "bundle": f"prf-0-seeded-{kind}-{nonce[:7]}", "result": result,
            "observed": re.sub(r"[^A-Za-z0-9 ,./:()'-]", "", str(got.get("observed") or ""))[:200], "caught": result != "REPRODUCED"}


def record_of(outcome, run_url, at):
    return {"v": 1, "kind": "seeded-known-bad", "internal": True, "listed": False, "seeded": outcome["seeded"], "bundle": outcome["bundle"],
            "result": outcome["result"], "observed": outcome["observed"], "caught": bool(outcome["caught"]), "at": at, "run": run_url}


def read_records(folder=SEEDED_DIR):
    out = []
    for path in sorted(pathlib.Path(folder).glob("*.json")):
        try:
            r = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if isinstance(r, dict) and r.get("kind") == "seeded-known-bad" and r.get("seeded") in KINDS:
            out.append(r)
    return out


def figure(records):
    """The published figure: a count and its Wilson 95% lower bound, never a bare rate."""
    seeded, caught = len(records), sum(1 for r in records if r.get("caught") is True and r.get("result") != "REPRODUCED")
    lower = wilson_lower(caught, seeded)
    by = {k: {"seeded": sum(1 for r in records if r["seeded"] == k), "caught": sum(1 for r in records if r["seeded"] == k and r.get("caught") is True and r.get("result") != "REPRODUCED")} for k in KINDS}
    says = (f"Caught {caught} of {seeded} seeded known-bad bundles; with 95% confidence at least {lower * 100:.1f}% of such bundles are caught (Wilson lower bound)."
            if seeded else "No known-bad bundle has been seeded yet.")
    return {"v": 1, "kind": "catch-rate", "about": "HB-077: known-bad bundles seeded into a share of rescores, internal only and never listed as work; the figure is a count with its Wilson 95% lower bound, never a bare rate.",
            "seeded": seeded, "caught": caught, "wilsonLower95": None if lower is None else round(lower, 4), "byKind": by, "says": says,
            "newest": max((r.get("at") or "" for r in records), default=None) or None}


def figure_problems(published, records):
    out = []
    want = figure(records)
    if published != want:
        out.append("reports/catch-rate.json is not the recompute of reports/catch-rate/seeded/")
    for key in ("rate", "catchRate", "percent", "share"):
        if isinstance(published, dict) and key in published:
            out.append(f"a bare rate field: {key}")
    for r in records:
        if not SEEDED_ID.match(str(r.get("bundle"))) or r.get("internal") is not True or r.get("listed") is not False:
            out.append(f"{r.get('bundle')}: a seeded record must be internal, unlisted and named prf-0-seeded-*")
    listed = [p for p in (ROOT / "rescores").glob("*/*.json") if p.name.startswith("prf-0-seeded-")]
    if listed:
        out.append(f"a seeded bundle is listed as real work: {listed[0]}")
    return out


def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    def gone(*_a, **_k):
        raise urllib.error.HTTPError(DEAD_URL, 404, "Not Found", {}, None)

    for kind, expect in (("stale-source", "UNABLE"), ("failed-verdict", "DIFFERENT"), ("dead-url", "UNABLE")):
        got = seed("1", "prf-1-x-0000000", force=kind, opener=gone)
        want(f"{kind} is refused ({expect})", got["result"] == expect and got["caught"] is True, got)
    # The same fixture with an honest bundle REPRODUCES, so a refusal above is the bad part, not a broken fixture.
    honest = verify_claims.verify(bundle_for("honest", "0" * 16), FIXTURE / "root")
    want("an honest bundle of the fixture tool reproduces", honest["result"] == "REPRODUCED", honest)
    want("3 of 3 has a lower bound of 43.85%, not 100%", round(wilson_lower(3, 3), 4) == 0.4385, wilson_lower(3, 3))
    want("0 of 0 has no bound", wilson_lower(0, 0) is None)
    want("20 of 20", round(wilson_lower(20, 20), 4) == 0.8389, wilson_lower(20, 20))
    picks = [pick(n, "prf-547-x-1234567") for n in range(4000)]
    share = sum(1 for p in picks if p) / len(picks)
    want("about one run in eight is picked", 0.10 < share < 0.15, share)
    want("each kind is picked", {p for p in picks if p} == set(KINDS), {p for p in picks if p})
    records = [record_of(seed("1", "b", force=k, opener=gone), "https://github.com/x/bee-self-test/actions/runs/1", "2026-12-05T00:00:00Z") for k in KINDS]
    fig = figure(records)
    want("the figure counts and bounds, with no bare rate", (fig["seeded"], fig["caught"], fig["wilsonLower95"]) == (3, 3, 0.4385) and "rate" not in fig, fig)
    want("its sentence says the bound", "at least 43.9%" in fig["says"] and "100%" not in fig["says"], fig["says"])
    missed = records[:2] + [{**records[2], "result": "REPRODUCED", "caught": False}]
    want("a seeded bundle that reproduced is a miss", figure(missed)["caught"] == 2, figure(missed))
    want("a stale published figure fails", figure_problems({**fig, "caught": 2}, records) != [])
    want("a bare rate field fails", any("bare rate" in p for p in figure_problems({**fig, "rate": 1.0}, records)))
    want("a seeded record that is not internal fails", figure_problems(figure([{**records[0], "internal": False}]), [{**records[0], "internal": False}]) != [])
    for line in bad:
        print("FAIL", line)
    print(f"catch rate self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--check"]:
        records = read_records()
        try:
            published = json.loads(FIGURE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("reports/catch-rate.json could not be read", file=sys.stderr)
            return 2
        problems = figure_problems(published, records)
        for p in problems:
            print(f"catch rate: {p}", file=sys.stderr)
        print(f"catch rate: {published.get('says')}", file=sys.stderr)
        return 1 if problems else 0
    if argv[:1] == ["--seed"] and len(argv) >= 3:
        out = argv[argv.index("--json") + 1] if "--json" in argv else None
        force = argv[argv.index("--force") + 1] if "--force" in argv else None
        if force is not None and force not in KINDS:
            return 2
        got = seed(argv[1], argv[2], force=force)
        print(json.dumps(got) if got else "not picked")
        if out and got:
            pathlib.Path(out).write_text(json.dumps(got) + "\n", encoding="utf-8")
        return 0
    if argv[:1] == ["--record"] and len(argv) == 3:
        try:
            outcome = json.loads(pathlib.Path(argv[1]).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        if outcome.get("seeded") not in KINDS or outcome.get("result") not in ("REPRODUCED", "DIFFERENT", "UNABLE"):
            return 2
        at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        run_url = argv[2] if re.fullmatch(r"https://github\.com/[\w.-]+/bee-self-test/actions/runs/\d{1,20}", argv[2]) else None
        SEEDED_DIR.mkdir(parents=True, exist_ok=True)
        name = f"{at[:10]}-{(run_url or '').rsplit('/', 1)[-1] or outcome['bundle']}.json"
        (SEEDED_DIR / name).write_text(json.dumps(record_of(outcome, run_url, at), indent=2) + "\n", encoding="utf-8")
        FIGURE.write_text(json.dumps(figure(read_records()), indent=2) + "\n", encoding="utf-8")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
