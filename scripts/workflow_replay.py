#!/usr/bin/env python3
"""Re-runs one agent workflow's replay as a peer, from public sources only (B-27, S17 of the 24 Nov 2026 dev update).

The agents service writes a replay bundle into the builder agent's repository,
workflows/<slug>/replay/<digest>.json: the workflow's verdict on each published folder it replayed on, with writes
stopped. A workflow is served only after a peer of a different owner re-runs that replay and gets the same verdicts
(core agent-workflow.ts agentWorkflowServable). This script is that re-run. For each input the bundle names it reads,
on its own:

  - the tool folder's files, from the builder's repository tree at main (tools/<tool>/...),
  - the folder's README.md card, raw from main,
  - the tool's runner verdict from this repository's results/<repo>/<tool>.json (the host assumes "passed"; the peer
    reads it),

and runs the workflow's deterministic checks as a replay does (core agentWorkflowRunOn with writes false): input_check
(a README card, front matter, every file the card refers to in the folder), runner_verdict (passed), licence_gate (a
licence that is not null, none, unknown or other). Host request, upload, receipt and fetch-back are skipped in a replay,
as they are in the service. The ported checks follow agent-workflow.ts (agentWorkflowFrontMatter,
agentWorkflowReferenced, agentWorkflowRunOn); fixtures/workflow-replay holds cases that fail when the two drift.

Result: REPRODUCED when every input's outcome matches the bundle's, DIFFERENT when one does not, UNABLE when the bundle
or an input could not be read.

A learned workflow (B-27 stage 6, core agent-workflow-learned.ts) carries its definition in the bundle, format
"hive-workflow-learned-v1", and its runs with every node's recorded output and sha256. A model never answers twice the
same, so its re-run is from the bundle alone: the definition must hash to the bundle's digest, each recorded output to
its sha256, and every require and check, run again on those outputs, must come to the same outcome at the same node
(core agentWorkflowLearnedReproduce). An adopted copy of the first workflow is the first workflow, read in the
adopter's repository.

The one copy of this script is hivemind-os/scripts/workflows/workflow_replay.py in the HivemindOS monorepo, which
hivemind-os/src/shared/hive/tests/agent-workflow-learned.test.ts runs beside the core on the same fixtures; the
self-test runner (bee-self-test scripts/workflow_replay.py) carries it as it is.

  python3 scripts/workflow_replay.py <bundle raw URL> --repo <repo> [--json out.json]
  python3 scripts/workflow_replay.py --fixtures fixtures/workflow-replay
  python3 scripts/workflow_replay.py --bundle <bundle.json>     (a learned bundle from a file, for the parity test)
"""
import hashlib
import json
import os
import re
import sys
import urllib.request

LEARNED_FORMAT = "hive-workflow-learned-v1"
# JavaScript's String.prototype.trim and \s, so a check counts what the service counts.
JS_SPACE = "\t\n\v\f\r                  　﻿"
LINKS = re.compile("https://[^" + re.escape(JS_SPACE) + r")\]>\"']+")


def js_trim(text):
    return (text or "").strip(JS_SPACE)


def js_len(text):
    """String length as JavaScript counts it (UTF-16 code units)."""
    return len((text or "").encode("utf-16-le")) // 2


def sha256(text):
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def js_json(value):
    """JSON.stringify's bytes for the plain values a definition holds."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def canonical_learned(w):
    """core agentWorkflowLearnedCanonical: fixed key order, tool arguments sorted."""
    def node(n):
        kind = n.get("kind")
        if kind == "require":
            return {"id": n.get("id"), "kind": kind, "fields": list(n.get("fields") or [])}
        if kind == "tool":
            args = n.get("args") or {}
            return {"id": n.get("id"), "kind": kind, "tool": n.get("tool"), "args": {k: args[k] for k in sorted(args)}}
        if kind == "model":
            out = {"id": n.get("id"), "kind": kind, "prompt": n.get("prompt")}
            if n.get("most"):
                out["most"] = n["most"]
            return out
        if kind == "check":
            out = {"id": n.get("id"), "kind": kind, "of": n.get("of")}
            for key in ("least", "most", "links"):
                if n.get(key) is not None:
                    out[key] = n[key]
            for key in ("includes", "excludes"):
                if n.get(key):
                    out[key] = list(n[key])
            return out
        return {"id": n.get("id"), "kind": kind, "path": n.get("path"), "from": n.get("from")}
    return js_json({"format": w.get("format"), "slug": w.get("slug"), "job": w.get("job"), "envelope": list(w.get("envelope") or []),
                    "inputs": list(w.get("inputs") or []), "nodes": [node(n) for n in (w.get("nodes") or [])]})


def check_text(n, text):
    """core agentWorkflowLearnedCheckText: None when it holds, else why not."""
    t = text or ""
    if n.get("least") is not None and js_len(js_trim(t)) < n["least"]:
        return "%s has %d characters, under %d" % (n.get("of"), js_len(js_trim(t)), n["least"])
    if n.get("most") is not None and js_len(t) > n["most"]:
        return "%s has %d characters, over %d" % (n.get("of"), js_len(t), n["most"])
    if n.get("links") is not None:
        links = len(set(LINKS.findall(t)))
        if links < n["links"]:
            return "%s has %d links, under %d" % (n.get("of"), links, n["links"])
    lower = t.lower()
    for word in n.get("includes") or []:
        if word.lower() not in lower:
            return '%s does not say "%s"' % (n.get("of"), word)
    for word in n.get("excludes") or []:
        if word.lower() in lower:
            return '%s says "%s"' % (n.get("of"), word)
    return None


def run_learned(w, inp, recorded):
    """core agentWorkflowLearnedRun with writes stopped, each tool and model node answering its recorded output:
    (outcome, the node it handed back at or None)."""
    outputs = {}
    for n in w.get("nodes") or []:
        kind, nid = n.get("kind"), n.get("id")
        if kind == "require":
            if any(not js_trim(str(inp.get(f) or "")) for f in n.get("fields") or []):
                return "handed_back", nid
        elif kind in ("tool", "model"):
            out = (recorded.get(nid) or {}).get("out")
            out = out if isinstance(out, str) else ""
            if not js_trim(out):
                return "handed_back", nid
            outputs[nid] = out
        elif kind == "check":
            if check_text(n, outputs.get(n.get("of"), "")):
                return "handed_back", nid
    return "answered", None


def reproduce_learned(bundle):
    """REPRODUCED / DIFFERENT / UNABLE for a learned bundle, from the bundle alone."""
    w = (bundle or {}).get("definition") or {}
    if w.get("format") != LEARNED_FORMAT:
        return "UNABLE", "the bundle carries no learned definition"
    if bundle.get("workflowDigest") != sha256(canonical_learned(w))[:16]:
        return "UNABLE", "the bundle is for another digest"
    runs = bundle.get("runs") or []
    if not runs:
        return "UNABLE", "the bundle names no runs"
    differ = []
    for r in runs:
        recorded = {n.get("id"): n for n in (r.get("nodes") or [])}
        for n in recorded.values():
            if isinstance(n.get("out"), str) and sha256(n["out"]) != n.get("sha256"):
                return "DIFFERENT", "%s: %s's recorded output does not hash to its sha256" % (r.get("key"), n.get("id"))
        outcome, at = run_learned(w, r.get("input") or {}, recorded)
        if outcome != r.get("outcome") or at != r.get("handedBackAt"):
            differ.append("%s: %s at %s, the bundle says %s at %s" % (r.get("key"), outcome, at or "the end", r.get("outcome"), r.get("handedBackAt") or "the end"))
    if differ:
        return "DIFFERENT", "; ".join(differ)[:200]
    return "REPRODUCED", "%d of %d inputs agree" % (len(runs), len(runs))


def is_learned(bundle):
    return ((bundle or {}).get("definition") or {}).get("format") == LEARNED_FORMAT

ORG = os.environ.get("GITHUB_REPOSITORY_OWNER", "HivemindOS-Agents")
FRONT = re.compile(r"^---\r?\n([\s\S]*?)\r?\n---")
KV = re.compile(r"^([A-Za-z_][\w-]*):\s*(.*)$")
LINK = re.compile(r"\]\((?!https?:|#|mailto:)([^)\s]+)\)")
PATH = re.compile(r"""^\s*-?\s*path:\s*["']?([^"'\s]+)["']?\s*$""", re.M)
NO_LICENCE = re.compile(r"^(?:null|none|unknown|other)$", re.I)


def front_matter(card):
    m = FRONT.match(card or "")
    if not m:
        return None
    out = {}
    for line in re.split(r"\r?\n", m.group(1)):
        kv = KV.match(line)
        if kv:
            out[kv.group(1)] = kv.group(2).strip()
    return out


def referenced(card):
    text = card or ""
    links = [p[2:] if p.startswith("./") else p for p in LINK.findall(text)]
    paths = [p[2:] if p.startswith("./") else p for p in PATH.findall(text)]
    seen, out = set(), []
    for p in links + paths:
        if "*" in p or p in seen:
            continue
        seen.add(p)
        out.append(p)
    return out


def run_on(inp):
    """One input through the replay's checks: ("answered", None) or ("handed_back", why). Mirrors agentWorkflowRunOn
    with writes false for the first workflow's node order: input_check, runner_verdict, licence_gate, then the write and
    fetch-back nodes, which a replay skips."""
    have = set(inp["files"])
    card = inp.get("card")
    fm = front_matter(card)
    if not card or "README.md" not in have:
        return "handed_back", "no README.md card in the folder"
    if fm is None:
        return "handed_back", "its card has no front matter"
    missing = [p for p in referenced(card) if p not in have]
    if missing:
        return "handed_back", "its card refers to files not in the folder: " + ", ".join(missing[:3])
    if inp.get("verdict") != "passed":
        return "handed_back", "its runner verdict is %s, not passed" % (inp.get("verdict") or "missing")
    licence = (fm.get("license") or "").replace('"', "").replace("'", "")
    if not licence or NO_LICENCE.match(licence):
        return "handed_back", "its card names no licence"
    return "answered", None


def compare(bundle, inputs):
    """REPRODUCED / DIFFERENT / UNABLE, and a short line on what differed."""
    expected = ((bundle or {}).get("replay") or {}).get("inputs") or []
    if not expected:
        return "UNABLE", "the bundle names no inputs"
    by_tool = {i["tool"]: i for i in inputs}
    differ = []
    for e in expected:
        inp = by_tool.get(e.get("tool"))
        if inp is None:
            return "UNABLE", "could not read %s" % e.get("tool")
        outcome, _ = run_on(inp)
        if outcome != e.get("outcome"):
            differ.append("%s: %s, the bundle says %s" % (e.get("tool"), outcome, e.get("outcome")))
    if differ:
        return "DIFFERENT", "; ".join(differ)[:200]
    return "REPRODUCED", "%d of %d inputs agree" % (len(expected), len(expected))


def get(url, accept="application/json"):
    req = urllib.request.Request(url, headers={"user-agent": "bee-self-test workflow-replay", "accept": accept})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8", "replace")


def read_inputs(repo, bundle):
    tree = json.loads(get("https://api.github.com/repos/%s/%s/git/trees/main?recursive=1" % (ORG, repo)))
    paths = [t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"]
    out = []
    for e in ((bundle.get("replay") or {}).get("inputs") or []):
        tool = e.get("tool") or ""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", tool):
            continue
        prefix = "tools/%s/" % tool
        files = [p[len(prefix):] for p in paths if p.startswith(prefix)]
        try:
            card = get("https://raw.githubusercontent.com/%s/%s/main/tools/%s/README.md" % (ORG, repo, tool), "text/plain")
        except Exception:
            card = None
        verdict = None
        result = os.path.join("results", repo, tool + ".json")
        if os.path.exists(result):
            try:
                verdict = "passed" if json.load(open(result)).get("result") == "success" else "failed"
            except Exception:
                verdict = None
        out.append({"tool": tool, "files": files, "card": card, "verdict": verdict})
    return out


def fixtures(folder):
    n = 0
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".json"):
            continue
        case = json.load(open(os.path.join(folder, name)))
        got, _ = reproduce_learned(case["bundle"]) if is_learned(case["bundle"]) else compare(case["bundle"], case["inputs"])
        assert got == case["expect"], "%s: %s, expected %s" % (name, got, case["expect"])
        n += 1
    # The ported checks, one by one (each fails if agent-workflow.ts and this drift apart).
    card = "---\nlicense: mit\n---\n# x\n\nRows: [data.csv](data.csv)\n- path: ./extra/b.parquet\n"
    assert front_matter(card) == {"license": "mit"}; n += 1
    assert referenced(card) == ["data.csv", "extra/b.parquet"]; n += 1
    ok = {"files": ["README.md", "data.csv", "extra/b.parquet"], "card": card, "verdict": "passed"}
    assert run_on(ok) == ("answered", None); n += 1
    assert run_on({**ok, "files": ["README.md"]})[0] == "handed_back"; n += 1
    assert run_on({**ok, "verdict": "failed"})[1].startswith("its runner verdict is failed"); n += 1
    assert run_on({**ok, "card": card.replace("license: mit", "license: other")})[1] == "its card names no licence"; n += 1
    assert run_on({**ok, "card": "# no front matter\n"})[1] == "its card has no front matter"; n += 1
    print("workflow replay: %d cases pass" % n)


def main(argv):
    if argv[:1] == ["--fixtures"]:
        fixtures(argv[1])
        return 0
    if argv[:1] == ["--bundle"]:
        result, observed = reproduce_learned(json.load(open(argv[1])))
        print(json.dumps({"result": result, "observed": observed}))
        return 0
    url = argv[0]
    repo = argv[argv.index("--repo") + 1] if "--repo" in argv else ""
    out_path = argv[argv.index("--json") + 1] if "--json" in argv else None
    try:
        bundle = json.loads(get(url))
        result, observed = reproduce_learned(bundle) if is_learned(bundle) else compare(bundle, read_inputs(repo, bundle))
    except Exception as e:
        result, observed = "UNABLE", "could not read: %s" % str(e)[:120]
    out = {"result": result, "observed": observed}
    if out_path:
        json.dump(out, open(out_path, "w"))
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
