#!/usr/bin/env python3
"""Second reads by a different operator (dev update 2026-11-27 row 134 Phase 3; 2 Dec 2026 update, row 209, HB-150;
guards 441, 442 and 443).

A re-runner copies the kit (outside/cross-rerun-template.yml) into a public repository they own, runs it on a target from
the board (cross-reruns/board.json: a Hive tool's proof bundle, or a listed outside entry), and opens a bee-scouts issue
titled "HiveOS Evidence Lab re-run: <target>" with the run's address. Daily, cross-rerun-intake.yml checks each one
through GitHub's API only, never a string in their workflow file:

  - the run is public, finished and succeeded, in a repository whose owner (as the API says) is the account in the
    address, and is not HivemindOS's; its workflow file is .github/workflows/hiveos-cross-rerun.yml at the run's head
    commit, and that file is the kit as published at the bee-self-test commit it pins (only the pinned-commit line, and
    in the first kit the bundle line, may differ), and that commit is in bee-self-test's history; the run's title names
    the target (the first kit: its bundle line does);
  - its artifact hiveos-rerun holds the results file for the same target, and the logs in it hash to the file's
    log_sha256.

The operator is an owner cluster, not a string: the run's owner, the organisations it publicly belongs to (or, for an
organisation, its public members), and any wallet it declares, joined with every earlier record that shares one of them.
`operator_basis` stores what was read. The target's own owner never counts (a cluster holding it is refused), nor does any
cluster with a Hive wallet. One record per cluster per target and commit; a later run of the same commit replaces it only
after 30 days. A results file sent any other way (pasted in the issue) is kept as self-reported and never counts.

What a record counts as (`state`, `counts_as_checked`): "checked" only when the re-run reproduced the Lab's own result
(a Hive bundle: REPRODUCED on all 3 runs, on the runtime the claim needs; an outside entry: the same counts as the Lab's
sandbox on all 3 runs), the suite passes scripts/test_quality.py (at least 5 tests, none skipped, not trivial, not flaky,
no failure from a missing key or the network), every field is on the record (guard 442's lint), the cluster is within
its share (at most one read while fewer than 5 count, then no cluster above 20%; the weekly check fails on a share
only once 5 count in 3 clusters, and prints the shares before that), and the read is under 30 days old
(then "ran, not re-checked"; 30 days is the row's default, and the Lab's own card goes stale after 7). A mixed result
reads "Ran, mixed"; anything else "Ran", with the reason. The card line: "Re-run reproduced the project's own tests at
commit X on date Y, 3 of 3 runs. Not a security review."

  cross_rerun_intake.py run       records new reads, then writes cross-reruns/board.json (GITHUB_TOKEN for artifacts)
  cross_rerun_intake.py board     cross-reruns/board.json only
  cross_rerun_intake.py --check   guards 441, 442 and 443, weekly: the checked count against the Lab's live index,
                                  cluster shares, a re-run command for every board row, the "checked" lint, 5 random
                                  records replayed, and the cost line (cross-reruns/cost.jsonl)
  cross_rerun_intake.py --self-test

Runs no outside code: it reads JSON, one workflow file and the artifact."""
import base64, datetime, hashlib, io, json, os, pathlib, random, re, sys, urllib.error, urllib.parse, urllib.request, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chains  # noqa: E402
import outside_record  # noqa: E402
import runtime_verdict  # noqa: E402
import second_read  # noqa: E402
import test_quality  # noqa: E402
from outside_batch import GH, RAW, Reader  # noqa: E402

ORG = os.environ.get("GITHUB_REPOSITORY_OWNER", "HivemindOS-Agents")
LAB_INDEX = "https://evidence.hivemindos.app/v1/watch/index.v2.json"
TITLE = re.compile(r"^HiveOS Evidence Lab re-run: (\S+)$")
RUN_URL = re.compile(r"https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})/actions/runs/([0-9]{1,20})")
PIN = re.compile(r"repository:\s*HivemindOS-Agents/bee-self-test\s*\n\s*ref:\s*([0-9a-f]{40})\b", re.I)
KIT_PATH = ".github/workflows/hiveos-cross-rerun.yml"
KIT_SOURCE = "outside/cross-rerun-template.yml"
LAPSE_DAYS = 30
LAB_FRESH_DAYS = 7  # core evidence-lab.ts EVIDENCE_LAB_DECAY_DAYS: the Lab's own card reads stale after this
SHARE = 0.20
SHARE_FROM = 5  # N: the 20% rule can fail the check from this many counted reads (owner's pick, 5 Dec 2026: 5)
SHARE_CLUSTERS = 3  # and only once this many clusters hold them (row 209 correction, 3 Dec add-on)
REPLAY = 5
CHECKED_FIELDS = ("commit", "image", "command", "runs", "log_sha256", "at", "assertion", "lapses_at")


class ByteReader(Reader):
    """Adds artifact downloads: the API answers a redirect to storage, which is fetched without the token."""

    def zip(self, url):
        if self.fixtures is not None:
            hit = self.fixtures.get(url)
            return base64.b64decode(hit["b64"]) if hit else None

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        headers = {"user-agent": "bee-self-test-cross-rerun", "accept": "application/vnd.github+json"}
        if self.token:
            headers["authorization"] = f"Bearer {self.token}"
        try:
            urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url, headers=headers), timeout=20)
            return None
        except urllib.error.HTTPError as answer:
            where = answer.headers.get("location") if answer.code in (301, 302, 303, 307) else None
        except Exception:
            return None
        if not where or not where.startswith("https://"):
            return None
        try:
            with urllib.request.urlopen(urllib.request.Request(where, headers={"user-agent": "bee-self-test-cross-rerun"}), timeout=30) as got:
                return got.read(20_000_000)
        except Exception:
            return None


def stamp(dt):
    return outside_record.stamp_of(dt)


def search_url(org):
    q = f'repo:{org}/bee-scouts in:title "HiveOS Evidence Lab re-run"'
    return f"{GH}/search/issues?q={urllib.parse.quote(q)}&per_page=100"


def kit_text(text):
    """The kit with the lines a re-runner may change blanked: the pinned commit, and the first kit's bundle line."""
    t = re.sub(r"(ref:\s*)[0-9a-f]{40}", r"\g<1><pin>", text or "")
    t = re.sub(r"(HIVE_BUNDLE:\s*)\S+", r"\g<1><bundle>", t)
    return t.replace("\r\n", "\n").strip()


def slug(target):
    return target.replace("/", "__")


# ---- operator clusters ------------------------------------------------------------------------------------------

def cluster_of(reader, run, wallets):
    """What the API says about the run's owner: {owner, type, orgs or members, wallets, members (all, lower case)}."""
    owner = (run.get("repository") or {}).get("owner") or {}
    login, kind = str(owner.get("login") or ""), str(owner.get("type") or "")
    basis = {"owner": login, "type": kind, "wallets": sorted({w.lower() for w in wallets})}
    if kind == "Organization":
        got = reader.json(f"{GH}/orgs/{login}/public_members?per_page=100")
        basis["members"] = sorted({str(m.get("login") or "") for m in (got or []) if isinstance(m, dict)} - {""})
        basis["read"] = "public members" if got is not None else "public members not read"
    else:
        got = reader.json(f"{GH}/users/{login}/orgs?per_page=100")
        basis["orgs"] = sorted({str(o.get("login") or "") for o in (got or []) if isinstance(o, dict)} - {""})
        basis["read"] = "public organisations" if got is not None else "public organisations not read"
    basis["accounts"] = sorted({login.lower(), *(x.lower() for x in basis.get("members", []) + basis.get("orgs", []))})
    return basis


def join_cluster(basis, records):
    """The cluster id: an earlier record's, when it shares an account or a wallet; else the owner's own login."""
    mine = set(basis["accounts"]) | set(basis["wallets"])
    for rec in sorted(records, key=lambda r: str(r.get("at") or "")):
        b = rec.get("operator_basis") or {}
        theirs = set(b.get("accounts") or []) | set(b.get("wallets") or []) | {str(b.get("cluster") or "")}
        if mine & theirs:
            return b.get("cluster") or str(rec.get("operator") or "").lower()
    return basis["owner"].lower()


def share_allows(counted_by_cluster, cluster):
    """At most one read per cluster while fewer than 5 count; from then on no cluster above 20% of the counted reads."""
    total = sum(counted_by_cluster.values()) + 1
    have = counted_by_cluster.get(cluster, 0) + 1
    return have <= max(1, int(SHARE * total)) if total >= SHARE_FROM else have <= 1


def share_findings(counted):
    """Guard 441's share rule over the counted reads per cluster: (problems, notes). The rule fails only once both the
    count reaches SHARE_FROM (N) and SHARE_CLUSTERS clusters exist (row 209, corrected by the 3 Dec add-on): before that
    it prints the shares and does not fail. Then any cluster above 20% of the counted reads fails."""
    total = sum(counted.values())
    shares = ", ".join(f"{c} {n}/{total}" for c, n in sorted(counted.items(), key=lambda kv: (-kv[1], str(kv[0])))) or "none"
    if total < SHARE_FROM or len(counted) < SHARE_CLUSTERS:
        return [], [f"cluster shares (not enforced until {SHARE_FROM} counted reads in {SHARE_CLUSTERS} clusters; now {total} in {len(counted)}): {shares}"]
    bad = [f"operator cluster {c} holds {n} of {total} counted reads (over {int(SHARE * 100)}%)" for c, n in counted.items() if n > SHARE * total]
    return bad, [f"cluster shares (enforced): {shares}"]


# ---- the record ---------------------------------------------------------------------------------------------------

def lint_checked(rec):
    """Guard 442: the fields a "checked" record must carry; the missing ones."""
    miss = [k for k in CHECKED_FIELDS if not rec.get(k)]
    if rec.get("image") and "@sha256:" not in str(rec["image"]):
        miss.append("image digest")
    if not isinstance(rec.get("runs"), list) or len(rec.get("runs") or []) != 3:
        miss.append("3 runs")
    if rec.get("kind") == "cross-rerun" and rec.get("subject_kind") == "outside" and not rec.get("counts"):
        miss.append("counts")
    return miss


def assertion(subject_kind, commit, at):
    what = "the project's own tests" if subject_kind == "outside" else "the tool's claim"
    return f"Re-run reproduced {what} at commit {str(commit)[:7]} on {at[:10]}, 3 of 3 runs. Not a security review."


def outside_result(got, ours):
    """An outside entry's result against the Lab's own sandbox record: REPRODUCED, DIFFERENT, or why it cannot tell."""
    if not ours:
        return None, "the Lab has no result for this entry"
    if ours.get("commit") != got.get("commit"):
        return None, "a different commit from the Lab's"
    if ours.get("state") == "held":
        return None, "the Lab's own counts are held for the project to respond"
    if ours.get("state") != "ran":
        return None, "the Lab's own run could not run here"
    want = (ours.get("passed"), ours.get("failed"), ours.get("total"))
    runs = [(r.get("passed"), r.get("failed"), r.get("total")) for r in got.get("runs") or []]
    if runs and all(r == want for r in runs):
        return "REPRODUCED", None
    return "DIFFERENT", None


def check(reader, target, body, ctx):
    """(record, None) when the submission holds, else (None, why). ctx: seed, results, records, hive_wallets, now, org."""
    hive = second_read.HIVE.match(target)
    entry = None if hive else next((e for e in ctx["seed"].get("entries", []) if e.get("repo", "").lower() == target.lower()), None)
    if not hive and not entry:
        return None, "not a Hive bundle or a listed outside entry"
    m = RUN_URL.search(body or "")
    if not m:
        return None, "no run address in the issue"
    owner, name, run_id = m.groups()
    if owner.lower() in outside_record.HIVE_OWNERS:
        return None, "HivemindOS's own run is not a different operator's"
    run = reader.json(f"{GH}/repos/{owner}/{name}/actions/runs/{run_id}")
    if not run:
        return None, "the run could not be read"
    repo_info = run.get("repository") or {}
    if repo_info.get("private") is not False or run.get("status") != "completed" or run.get("conclusion") != "success":
        return None, "the run is not public, finished and succeeded"
    if str((repo_info.get("owner") or {}).get("login") or "").lower() != owner.lower():
        return None, "the run's repository is not owned by the account in its address"
    path, sha = run.get("path"), run.get("head_sha")
    if str(path).split("@")[0] != KIT_PATH or not (isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha)):
        return None, f"the run is not {KIT_PATH}"
    status, text = reader.get(f"{RAW}/{owner}/{name}/{sha}/{KIT_PATH}")
    pin = PIN.search(text) if status == 200 else None
    if not pin or not reader.json(f"{GH}/repos/{ctx['org']}/bee-self-test/commits/{pin.group(1)}"):
        return None, "the workflow pins no bee-self-test commit in its history"
    s2, kit = reader.get(f"{RAW}/{ctx['org']}/bee-self-test/{pin.group(1)}/{KIT_SOURCE}")
    if s2 != 200 or kit_text(text) != kit_text(kit):
        return None, "the workflow is not the kit as published at the commit it pins"
    first_kit = "HIVE_BUNDLE:" in kit
    if first_kit:
        line = re.search(r"HIVE_BUNDLE:\s*(\S+)", text)
        if not line or line.group(1) != target:
            return None, "the run's bundle line does not name the target"
    elif run.get("display_title") != f"HiveOS second read: {target}":
        return None, "the run's title does not name the target"
    arts = reader.json(f"{GH}/repos/{owner}/{name}/actions/runs/{run_id}/artifacts") or {}
    art = next((a for a in arts.get("artifacts", []) if a.get("name") == "hiveos-rerun" and not a.get("expired")), None)
    blob = reader.zip(art["archive_download_url"]) if art and isinstance(art.get("archive_download_url"), str) else None
    try:
        z = zipfile.ZipFile(io.BytesIO(blob)) if blob else None
        got = json.loads(z.read("hiveos-rerun.json")) if z else None
    except (zipfile.BadZipFile, KeyError, ValueError):
        got, z = None, None
    if not isinstance(got, dict):
        return None, "the artifact holds no results file"
    if hive and (got.get("repo") != hive.group(1) or got.get("bundle") != hive.group(2)):
        return None, "the artifact does not hold this bundle's result"
    if not hive and str(got.get("target") or "").lower() != target.lower():
        return None, "the artifact does not hold this entry's result"
    run_logs = []
    if not first_kit:
        try:
            run_logs = [z.read(f"logs/run{k}.log").decode("utf-8", "replace") for k in (1, 2, 3)]
        except KeyError:
            return None, "the artifact lacks the three runs' logs"
        if hashlib.sha256("".join(run_logs).encode()).hexdigest() != got.get("log_sha256"):
            return None, "the logs do not hash to the results file's log_sha256"
    wallets = [w for w in got.get("operator_wallets") or [] if isinstance(w, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", w)]
    if {w.lower() for w in wallets} & ctx["hive_wallets"]:
        return None, "a declared wallet is HivemindOS's"
    basis = cluster_of(reader, run, wallets)
    subject_owner = (entry["repo"] if entry else "").split("/")[0].lower()
    if subject_owner and subject_owner in basis["accounts"]:
        return None, "the target's own operator never counts"
    if set(basis["accounts"]) & outside_record.HIVE_OWNERS:
        return None, "HivemindOS's own cluster is not a different operator"
    cluster = join_cluster(basis, ctx["records"])
    basis["cluster"] = cluster
    now = ctx["now"]
    rec = {"v": 2, "kind": "cross-rerun", "subject": target, "subject_kind": "hive" if hive else "outside",
           "repo": hive.group(1) if hive else entry["repo"], "bundle": hive.group(2) if hive else None,
           "operator": owner, "operator_differs": True, "operator_basis": basis, "their_run": m.group(0), "their_head_sha": sha,
           "pinned": pin.group(1), "parser_commit": got.get("parser_commit") or pin.group(1), "kit": "first" if first_kit else "second-read",
           "image": got.get("image"), "image_version": got.get("image_version"), "command": got.get("command"),
           "runs": got.get("runs"), "log_sha256": got.get("log_sha256"), "spend": got.get("spend"), "ran_at": got.get("at"),
           "at": stamp(now), "lapses_at": stamp(now + datetime.timedelta(days=LAPSE_DAYS))}
    why = None
    if hive:
        rec["result"] = got.get("result") if got.get("result") in ("REPRODUCED", "DIFFERENT", "UNABLE", "MIXED") else "UNABLE"
        rec["observed"] = re.sub(r"[^A-Za-z0-9 ,./:()'-]", "", str(got.get("observed") or ""))[:200]
        rec["commit"] = got.get("commit") or (got.get("runs") or [{}])[0].get("commit")
        # Row 179 (guard 396): the runtime the claim needs and the one it ran on; unknown reads inconclusive.
        clean = lambda v: v if isinstance(v, str) and all(runtime_verdict.TOKEN.match(t) for t in (runtime_verdict.tokens(v) or ["?"])) else None
        bundle_json = reader.json(f"{RAW}/{ctx['org']}/{rec['repo']}/main/proofs/{rec['bundle']}.json") or {}
        spath = str(((bundle_json.get("scorer") or {}) if isinstance(bundle_json, dict) else {}).get("path") or "")
        floor = runtime_verdict.floor(spath) if spath else (None if clean(got.get("runtime_required")) else runtime_verdict.UNKNOWN)
        required = runtime_verdict.union(clean(got.get("runtime_required")), floor)
        if isinstance(bundle_json, dict) and bundle_json.get("runtime_required"):
            required = runtime_verdict.union(bundle_json["runtime_required"], required)
        rec = runtime_verdict.stamp(rec, required, clean(got.get("runtime_ran")) or runtime_verdict.UNKNOWN)
        quality = {"state": "eligible" if rec["result"] == "REPRODUCED" else ("Ran, mixed" if rec["result"] == "MIXED" else "Ran"),
                   "reason": "3 of 3 runs reproduced" if rec["result"] == "REPRODUCED" else f"the re-run read {rec['result']}"}
        if first_kit:
            quality = {"state": "Ran", "reason": "the first kit ran once, with no image digest or logs"}
        if rec.get("runtime_verdict") != "matches" and quality["state"] == "eligible":
            quality = {"state": "Ran", "reason": "inconclusive: not on the runtime the claim needs"}
    else:
        rec["commit"] = got.get("commit")
        ours = ctx["results"].get(entry["repo"].lower())
        result, why = outside_result(got, ours)
        rec["result"] = result or "NOT COMPARED"
        quality = test_quality.classify([{k: r.get(k) for k in ("passed", "failed", "total") if k in r} for r in got.get("runs") or []], run_logs)
        if why and "held" in why:
            # The hold covers every count of a non-pass, whoever ran it: none is written until the Lab's own shows.
            rec["runs"] = [{"exit": r.get("exit"), "log_sha256": r.get("log_sha256")} for r in rec.get("runs") or []]
        else:
            first = (got.get("runs") or [{}])[0]
            rec["counts"] = {k: first.get(k) for k in ("passed", "failed", "total")} if isinstance(first, dict) and first.get("total") else None
    rec["quality"] = quality
    rec["assertion"] = assertion(rec["subject_kind"], rec.get("commit"), rec["at"]) if rec["result"] == "REPRODUCED" else None
    return rec, why


def settle(records, now):
    """Each record's state, in date order: who counts towards checked (guards 441 and 442)."""
    by_cluster = {}
    for rec in sorted(records, key=lambda r: str(r.get("at") or "")):
        if rec.get("self_reported"):
            rec.update(state="self-reported", counts_as_checked=False, why="a results file sent without a public run never counts")
            continue
        q = rec.get("quality") or {}
        cluster = (rec.get("operator_basis") or {}).get("cluster") or str(rec.get("operator") or "").lower()
        lapsed = rec.get("lapses_at") and now >= outside_record.parse(rec["lapses_at"])
        why = None
        if rec.get("result") != "REPRODUCED":
            why = q.get("reason") if q.get("state") != "eligible" else f"the re-run read {rec.get('result')}"
        elif q.get("state") != "eligible":
            why = q.get("reason")
        elif lint_checked(rec):
            why = "missing " + ", ".join(lint_checked(rec))
        elif lapsed:
            why = f"ran, not re-checked: older than {LAPSE_DAYS} days"
        elif not share_allows(by_cluster, cluster):
            why = "this operator already holds its share of reads"
        if why:
            state = "Ran, mixed" if q.get("state") == "Ran, mixed" or rec.get("result") == "MIXED" else ("ran, not re-checked" if lapsed and rec.get("result") == "REPRODUCED" else "Ran")
            rec.update(state=state, counts_as_checked=False, why=why)
        else:
            by_cluster[cluster] = by_cluster.get(cluster, 0) + 1
            rec.update(state="checked", counts_as_checked=True, why=None)
    return records


def record_path(root, rec):
    cluster = re.sub(r"[^a-z0-9-]", "-", str((rec.get("operator_basis") or {}).get("cluster") or rec.get("operator") or "x").lower())[:39]
    if rec.get("self_reported"):
        return root / "cross-reruns" / "self-reported" / f"{slug(rec['subject'])}--{rec.get('issue_number')}.json"
    if rec["subject_kind"] == "hive":
        return root / "cross-reruns" / rec["repo"] / f"{rec['bundle']}--{cluster}.json"
    return root / "cross-reruns" / "outside" / slug(rec["repo"]) / f"{str(rec.get('commit') or 'none')[:12]}--{cluster}.json"


def load_records(root):
    out = []
    for p in sorted((pathlib.Path(root) / "cross-reruns").rglob("*.json")):
        if p.name in ("board.json",):
            continue
        try:
            r = json.loads(p.read_text())
        except ValueError:
            continue
        if isinstance(r, dict) and r.get("kind") == "cross-rerun":
            r["_path"] = str(p)
            out.append(r)
    return out


def _dump(path, rec):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({k: v for k, v in rec.items() if not k.startswith("_")}, indent=2) + "\n")


def _ctx(root, now, org):
    root = pathlib.Path(root)
    try:
        seed = json.loads((root / "outside" / "seed.json").read_text())
    except (OSError, ValueError):
        seed = {"entries": []}
    results = {}
    for f in (root / "outside" / "results").glob("*.json"):
        try:
            r = json.loads(f.read_text())
            results[str(r.get("repo") or "").lower()] = r
        except ValueError:
            continue
    try:
        wallets = {w.lower() for w in json.loads((root / "outside" / "hive-wallets.json").read_text()).get("wallets", [])}
    except (OSError, ValueError):
        wallets = set()
    return {"seed": seed, "results": results, "records": load_records(root), "hive_wallets": wallets, "now": now, "org": org}


def run(reader, root=".", now=None, org=ORG, intake_run=""):
    root = pathlib.Path(root)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    found = reader.json(search_url(org))
    if found is None:
        print("the re-run issues could not be read", file=sys.stderr)
        return None
    ctx = _ctx(root, now, org)
    written, refused = [], []
    for item in sorted(found.get("items", []), key=lambda i: str(i.get("created_at") or "")):
        t = TITLE.match(str(item.get("title") or "").strip())
        if not t:
            continue
        target, body = t.group(1), str(item.get("body") or "")
        if not RUN_URL.search(body):
            pasted = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", body)
            if pasted:
                rec = {"v": 2, "kind": "cross-rerun", "subject": target, "subject_kind": "hive" if second_read.HIVE.match(target) else "outside", "self_reported": True,
                       "issue": item.get("html_url"), "issue_number": item.get("number"), "at": stamp(now), "operator": str((item.get("user") or {}).get("login") or ""),
                       "operator_differs": False, "sha256": hashlib.sha256(pasted.group(1).encode()).hexdigest()}
                path = record_path(root, rec)
                if not path.exists():
                    settle([rec], now)
                    _dump(path, rec)
                    written.append(str(path.relative_to(root)))
                continue
        rec, why = check(reader, target, body, ctx)
        if not rec:
            refused.append((item.get("html_url"), why))
            continue
        path = record_path(root, rec)
        old = next((r for r in ctx["records"] if r.get("_path") == str(path)), None)
        if old and old.get("commit") == rec.get("commit") and now < outside_record.parse(old.get("at") or stamp(now)) + datetime.timedelta(days=LAPSE_DAYS):
            # One read per operator cluster, target and commit; a re-run of the same commit renews it after 30 days.
            if old.get("their_run") != rec.get("their_run"):
                refused.append((item.get("html_url"), "this operator cluster already has a read of this target at this commit"))
            continue
        rec.update(intake_run=intake_run, issue=item.get("html_url"), note=why)
        ctx["records"] = [r for r in ctx["records"] if r.get("_path") != str(path)] + [dict(rec, _path=str(path))]
        written.append(str(path.relative_to(root)))
    settle(ctx["records"], now)
    for r in ctx["records"]:
        if r.get("_path") and str(pathlib.Path(r["_path"]).relative_to(root)) in written or r.get("_path") and _changed(r):
            _dump(pathlib.Path(r["_path"]), r)
    for url, why in refused:
        print(f"not recorded: {url}: {why}")
    return written


def _changed(rec):
    try:
        old = json.loads(pathlib.Path(rec["_path"]).read_text())
    except (OSError, ValueError):
        return True
    return any(old.get(k) != rec.get(k) for k in ("state", "counts_as_checked", "why"))


def hive_target(agent, tool):
    """A Hive tool's target, "hivepunk-<n>/<bundle id>": the repository from its bundle's address, else the agent's
    number (the index names an agent by its CAIP-19 id, which ends in it)."""
    m = re.search(r"github\.com/HivemindOS-Agents/(hivepunk-[0-9]{1,6})/", str(tool.get("bundle") or ""))
    n = m.group(1) if m else f"hivepunk-{str(agent.get('agent') or '').rsplit('/', 1)[-1]}"
    return f"{n}/{tool.get('bundle_id')}"


# ---- the board (row 209: "needs a second read") ----------------------------------------------------------------

def board(index, seed, records, now):
    """Every tool, Hive's and outside, under the same rules: its target, pinned commit, the copy-paste command and how
    many different operators' reads count for it now; fewest reads first, then the longest wait."""
    counted = {}
    for r in records:
        if r.get("counts_as_checked"):
            key = (str(r.get("subject") or "").lower(), str(r.get("commit") or ""))
            counted[key] = counted.get(key, 0) + 1
    rows = []
    for a in (index or {}).get("agents") or []:
        for t in a.get("tools") or []:
            if not t.get("bundle_id") or not t.get("pinned_commit"):
                continue
            target = hive_target(a, t)
            since = ((t.get("last_peer_rerun") or {}).get("at") or (index or {}).get("at") or stamp(now))
            rows.append({"target": target, "kind": "hive", "commit": t["pinned_commit"], "reads": counted.get((target.lower(), t["pinned_commit"]), 0),
                         "waiting_since": since, "command": f"gh workflow run hiveos-cross-rerun.yml -f target={target}"})
    for e in seed.get("entries") or []:
        if not e.get("commit") or not e.get("test"):
            continue
        rows.append({"target": e["repo"], "kind": "outside", "commit": e["commit"], "reads": counted.get((e["repo"].lower(), e["commit"]), 0),
                     "waiting_since": f"{e.get('added') or stamp(now)[:10]}T00:00:00Z" if len(str(e.get("added") or "")) == 10 else stamp(now),
                     "command": f"gh workflow run hiveos-cross-rerun.yml -f target={e['repo']}", "runs": f"cd {e.get('dir') or '.'} && {e['test']}"})
    rows.sort(key=lambda r: (r["reads"], r["waiting_since"], r["target"].lower()))
    return {"v": 1, "kind": "hiveos-second-read-board", "at": stamp(now), "kit": KIT_SOURCE,
            "how": "Copy the kit to .github/workflows/hiveos-cross-rerun.yml in a public repository you own, run the row's command there, then open a bee-scouts issue 'HiveOS Evidence Lab re-run: <target>' with the run's address.",
            "order": "fewest different-operator reads first, then the longest wait; Hive's tools and outside entries under the same rules",
            "rows": rows}


def write_board(reader, root, now):
    index = reader.json(LAB_INDEX)
    ctx = _ctx(root, now, ORG)
    settle(ctx["records"], now)
    b = board(index, ctx["seed"], ctx["records"], now)
    _dump(pathlib.Path(root) / "cross-reruns" / "board.json", b)
    return b


# ---- guards 441, 442 and 443: the weekly check ---------------------------------------------------------------

def expected_checked(index, records):
    """The Hive tools the Lab should show "checked": a counted REPRODUCED read of the tool's bundle at its pinned commit,
    newer than its last same-operator re-run, within the Lab's 7 days of the index's read."""
    at = outside_record.parse(index["at"]) if isinstance(index.get("at"), str) else None
    out = set()
    for a in index.get("agents") or []:
        for t in a.get("tools") or []:
            target = hive_target(a, t).lower()
            peer = (t.get("last_peer_rerun") or {}).get("at")
            for r in records:
                if not r.get("counts_as_checked") or str(r.get("subject") or "").lower() != target:
                    continue
                rat = outside_record.parse(r["at"])
                if at and (at - rat).days < LAB_FRESH_DAYS and (not peer or outside_record.parse(peer) <= rat):
                    out.add(target)
    return out


def weekly_check(reader, root, now, replay_n=REPLAY, rng=None):
    bad, notes = [], []
    index = reader.json(LAB_INDEX)
    ctx = _ctx(root, now, ORG)
    records = settle(ctx["records"], now)
    real = [r for r in records if not r.get("self_reported")]
    # Guard 441: the strip's checked count, recomputed from the records.
    if not isinstance(index, dict):
        bad.append("the Lab's index.v2.json was not read")
    else:
        live = {hive_target(a, t).lower() for a in index.get("agents") or [] for t in a.get("tools") or [] if t.get("state") == "checked"}
        want = expected_checked(index, real)
        if live != want:
            bad.append(f"checked tools: the Lab shows {len(live)}, the records give {len(want)} (only the Lab: {sorted(live - want)[:5]}; only the records: {sorted(want - live)[:5]})")
        notes.append(f"checked: {len(live)} on the Lab, {len(want)} from {len(real)} records")
        if not any("checked" in str(e) for e in index.get("outside") or []):
            notes.append("outside entries: the index publishes no checked state for them, so their count is not compared")
    counted = {}
    for r in real:
        if r.get("counts_as_checked"):
            c = (r.get("operator_basis") or {}).get("cluster") or r.get("operator")
            counted[c] = counted.get(c, 0) + 1
    share_bad, share_notes = share_findings(counted)
    bad += share_bad
    notes += share_notes
    b = board(index or {}, ctx["seed"], records, now)
    for row in b["rows"]:
        if not row.get("command") or not row.get("commit"):
            bad.append(f"board row {row.get('target')}: no re-run command or pinned commit")
    stored = _read_json(pathlib.Path(root) / "cross-reruns" / "board.json")
    if stored and {r["target"]: r["reads"] for r in stored.get("rows", [])} != {r["target"]: r["reads"] for r in b["rows"]}:
        bad.append("the stored board's read counts differ from the records")
    # Guard 442: the "checked" lint, and 5 records replayed through the API.
    for r in real:
        if r.get("state") == "checked" and lint_checked(r):
            bad.append(f"{r.get('_path')}: checked with {', '.join(lint_checked(r))} missing")
    rng = rng or random.Random()
    for r in rng.sample(real, min(replay_n, len(real))):
        why = replay(reader, r)
        if why and why.startswith("not replayable"):
            notes.append(f"{r.get('_path')}: {why}")
        elif why:
            bad.append(f"{r.get('_path')}: replay: {why}")
    # Guard 443: the cost line.
    spend = [float((t.get("last_peer_rerun") or {}).get("spend", {}).get("usd") or 0) for a in (index or {}).get("agents") or [] for t in a.get("tools") or [] if (t.get("last_peer_rerun") or {}).get("spend")]
    spend += [float((r.get("spend") or {}).get("usd") or 0) for r in real if isinstance(r.get("spend"), dict)]
    line = {"at": stamp(now), "entries": len(spend), "usd": round(sum(spend), 4), "per_entry": round(sum(spend) / len(spend), 4) if spend else None}
    cost_path = pathlib.Path(root) / "cross-reruns" / "cost.jsonl"
    prev = None
    try:
        prev = json.loads(cost_path.read_text().splitlines()[-1])
    except (OSError, ValueError, IndexError):
        prev = None
    if line["per_entry"] is None:
        notes.append("cost: no spend data on any read")
    elif prev and prev.get("per_entry") and line["per_entry"] > 2 * prev["per_entry"]:
        bad.append(f"cost per entry doubled: {prev['per_entry']} -> {line['per_entry']} USD")
    cost_path.parent.mkdir(parents=True, exist_ok=True)
    with open(cost_path, "a") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")
    notes.append(f"cost: {line['usd']} USD over {line['entries']} reads ({line['per_entry']} a read)")
    return bad, notes


def replay(reader, rec):
    """Re-read the record's run and re-hash its logs: None when it holds, else why."""
    m = RUN_URL.search(str(rec.get("their_run") or ""))
    if not m:
        return "no run address"
    owner, name, run_id = m.groups()
    run = reader.json(f"{GH}/repos/{owner}/{name}/actions/runs/{run_id}")
    if not run:
        return "not replayable: the run is gone"
    if run.get("head_sha") != rec.get("their_head_sha") or run.get("conclusion") != "success":
        return "the run's head commit or conclusion changed"
    if rec.get("kit") == "first":
        return None
    arts = reader.json(f"{GH}/repos/{owner}/{name}/actions/runs/{run_id}/artifacts") or {}
    art = next((a for a in arts.get("artifacts", []) if a.get("name") == "hiveos-rerun"), None)
    if not art or art.get("expired"):
        return "not replayable: the artifact expired"
    blob = reader.zip(art.get("archive_download_url") or "")
    try:
        z = zipfile.ZipFile(io.BytesIO(blob))
        logs = "".join(z.read(f"logs/run{k}.log").decode("utf-8", "replace") for k in (1, 2, 3))
    except Exception:
        return "not replayable: the artifact could not be read"
    return None if hashlib.sha256(logs.encode()).hexdigest() == rec.get("log_sha256") else "the logs no longer hash to the record"


def _read_json(p):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


# ---- self-test --------------------------------------------------------------------------------------------------

def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return base64.b64encode(buf.getvalue()).decode()


def self_test():
    import shutil, tempfile
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    org, pin = "HivemindOS-Agents", "b" * 40
    kit = (pathlib.Path(__file__).resolve().parent.parent / KIT_SOURCE).read_text()
    theirs = re.sub(r"(ref:\s*)[0-9a-f]{40}", r"\g<1>" + pin, kit)
    now = datetime.datetime(2026, 12, 10, 8, 0, tzinfo=datetime.timezone.utc)
    img = "node:22-bookworm@sha256:" + "7" * 64
    fx = {f"{GH}/repos/{org}/bee-self-test/commits/{pin}": {"body": {"sha": pin}}, f"{RAW}/{org}/bee-self-test/{pin}/{KIT_SOURCE}": {"body": kit}}
    issues = []
    logs = {k: f"Tests:       12 passed, 12 total\nrun {k}\n" for k in (1, 2, 3)}
    good_runs = [{"passed": 12, "failed": 0, "total": 12, "exit": 0, "skipped": 0, "log_sha256": hashlib.sha256(logs[k].encode()).hexdigest()} for k in (1, 2, 3)]

    def add(n, owner, target, *, kind="User", runs=None, log_text=None, workflow=None, title=None, orgs=(), members=(), wallets=(), conclusion="success", hive=None, path=KIT_PATH, extra=None):
        run_url = f"https://github.com/{owner}/rr/actions/runs/{n}"
        sha = f"{n:x}".rjust(40, "0")
        fx[f"{GH}/repos/{owner}/rr/actions/runs/{n}"] = {"body": {"repository": {"private": False, "owner": {"login": owner, "type": kind}}, "status": "completed", "conclusion": conclusion,
                                                                 "path": path, "head_sha": sha, "display_title": title or f"HiveOS second read: {target}"}}
        fx[f"{RAW}/{owner}/rr/{sha}/{KIT_PATH}"] = {"body": workflow if workflow is not None else theirs}
        lg = log_text or logs
        res = {"v": 2, "kind": "hiveos-second-read", "target": target, "repo": target.split("/")[0] if hive else target, "bundle": target.split("/")[1] if hive else None,
               "commit": "a" * 40, "command": "npm test", "image": img, "image_version": "ubuntu24 20261130.1", "parser_commit": pin, "runs": runs or good_runs,
               "log_sha256": hashlib.sha256("".join(lg[k] for k in (1, 2, 3)).encode()).hexdigest(), "at": "2026-12-09T10:00:00Z", "spend": {"usd": 0, "basis": "x"},
               "operator_wallets": list(wallets)}
        if hive:
            res.update(hive, commit="c" * 40)
        res.update(extra or {})
        fx[f"{GH}/repos/{owner}/rr/actions/runs/{n}/artifacts"] = {"body": {"artifacts": [{"name": "hiveos-rerun", "expired": False, "archive_download_url": f"{GH}/zip/{n}"}]}}
        fx[f"{GH}/zip/{n}"] = {"b64": _zip({"hiveos-rerun.json": json.dumps(res), **{f"logs/run{k}.log": lg[k] for k in (1, 2, 3)}})}
        fx[f"{GH}/users/{owner}/orgs?per_page=100"] = {"body": [{"login": o} for o in orgs]}
        fx[f"{GH}/orgs/{owner}/public_members?per_page=100"] = {"body": [{"login": m} for m in members]}
        issues.append({"title": f"HiveOS Evidence Lab re-run: {target}", "body": f"My run: {run_url}", "created_at": f"2026-12-09T{len(issues):02d}:00:00Z", "html_url": f"https://x/{n}", "number": n})

    add(1, "alice", "acme/tool", orgs=["alice-labs"])                                   # counts: checked
    add(2, "bob", "acme/tool", orgs=["alice-labs"])                                     # same org as alice: same cluster, no second count
    add(3, "acme", "acme/tool", kind="Organization")                                    # the target's own owner
    add(4, "carol", "acme/tool", runs=[good_runs[0], good_runs[1], {**good_runs[2], "passed": 11, "failed": 1}])  # flaky: Ran, mixed
    add(5, "dave", "acme/tool", workflow=theirs + "\n# changed\n")                     # not the kit
    add(6, "erin", "acme/tool", title="HiveOS second read: other/thing")               # title names another target
    add(7, "frank", "acme/held")                                                         # the Lab's own counts are held
    add(8, "gina", "acme/tool", log_text={1: "x", 2: "y", 3: "z"}, extra={"log_sha256": "0" * 64})  # logs do not hash
    add(9, "hank", "acme/tool", wallets=["0x0adb5f9299344bf4e1862713cabace0258e32673"])  # a Hive wallet
    add(10, "ivy", "acme/tool", wallets=["0x" + "1" * 40])
    add(11, "jack", "acme/other", wallets=["0x" + "1" * 40], kind="User")              # shares ivy's wallet: ivy's cluster
    add(12, "kim", "hivepunk-547/prf-547-demo-tool-0000001", hive={"result": "REPRODUCED", "runtime_required": "none", "runtime_ran": "node-22"})
    add(13, "lee", "acme/tiny", runs=[{"passed": 3, "failed": 0, "total": 3, "exit": 0}] * 3)  # fewer than 5 tests
    issues.append({"title": "HiveOS Evidence Lab re-run: acme/tool", "body": "here are my results ```json\n{\"passed\": 12}\n```", "created_at": "2026-12-09T20:30:00Z", "html_url": "https://x/99", "number": 99})
    fx[search_url(org)] = {"body": {"items": issues}}
    d = pathlib.Path(tempfile.mkdtemp(prefix="cross-rerun-"))
    (d / "outside" / "results").mkdir(parents=True)
    seed = {"entries": [{"repo": r, "commit": "a" * 40, "dir": ".", "test": "npm test", "added": "2026-11-27"} for r in ("acme/tool", "acme/held", "acme/other", "acme/tiny")]}
    (d / "outside" / "seed.json").write_text(json.dumps(seed))
    for r, st in (("acme/tool", "ran"), ("acme/held", "held"), ("acme/other", "ran"), ("acme/tiny", "ran")):
        body = {"repo": r, "commit": "a" * 40, "state": st}
        if st == "ran":
            body.update(passed=12 if r != "acme/tiny" else 3, failed=0, total=12 if r != "acme/tiny" else 3)
        (d / "outside" / "results" / f"{slug(r)}.json").write_text(json.dumps(body))
    (d / "outside" / "hive-wallets.json").write_text(json.dumps({"wallets": ["0x0Adb5f9299344bF4E1862713cABACe0258e32673"]}))
    fx[f"{RAW}/{org}/hivepunk-547/main/proofs/prf-547-demo-tool-0000001.json"] = {"body": {"scorer": {"path": "tools/x/selftest.mjs"}, "runtime_required": "none"}}
    got = run(ByteReader(fixtures=fx), d, now, org=org, intake_run="https://x/run")
    recs = {pathlib.Path(r["_path"]).name if "_path" in r else "": r for r in load_records(d)}
    byop = {r.get("operator"): r for r in load_records(d)}
    ok(byop.get("alice", {}).get("state") == "checked" and byop["alice"].get("counts_as_checked") is True, f"alice's read is checked: {byop.get('alice', {}).get('why')}")
    a = byop.get("alice", {})
    ok(a.get("assertion") == "Re-run reproduced the project's own tests at commit aaaaaaa on 2026-12-10, 3 of 3 runs. Not a security review." and not lint_checked(a), f"the card line and every field: {a.get('assertion')} {lint_checked(a)}")
    ok(a.get("operator_basis", {}).get("cluster") == "alice" and "alice-labs" in a.get("operator_basis", {}).get("orgs", []), f"operator_basis is stored: {a.get('operator_basis')}")
    ok("bob" not in byop and byop.get("alice", {}).get("operator") == "alice", "two accounts of one organisation count as 1 operator: bob's read of the same target is refused")
    ok("acme" not in byop, "the target's own owner counts 0")
    ok(byop.get("carol", {}).get("state") == "Ran, mixed", f"a flaky re-run reads Ran, mixed: {byop.get('carol', {}).get('state')}")
    ok("dave" not in byop and "erin" not in byop and "gina" not in byop and "hank" not in byop, "a changed kit, another target's title, logs that do not hash and a Hive wallet are refused")
    f = byop.get("frank", {})
    ok(f.get("state") == "Ran" and "counts" not in f and all("passed" not in r for r in f.get("runs", [])), f"a held entry's re-run keeps no counts: {f}")
    ok(byop.get("jack", {}).get("operator_basis", {}).get("cluster") == "ivy", "a shared wallet joins two accounts into one cluster")
    k = byop.get("kim", {})
    ok(k.get("subject_kind") == "hive" and k.get("state") == "checked" and k.get("operator_differs") is True and k.get("pinned") == pin, f"a Hive bundle read: {k.get('state')} {k.get('why')}")
    ok(byop.get("lee", {}).get("why") == "fewer than 5 tests (3)", f"a tiny suite stays Ran: {byop.get('lee', {}).get('why')}")
    sr = [r for r in load_records(d) if r.get("self_reported")]
    ok(len(sr) == 1 and sr[0]["state"] == "self-reported" and sr[0]["counts_as_checked"] is False, "a pasted results file is self-reported and counts 0")
    ok(run(ByteReader(fixtures=fx), d, now, org=org) == [], "one record per cluster, target and commit")
    ok(share_allows({"a": 1}, "a") is False and share_allows({"a": 1}, "b") is True and share_allows({"a": 1, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1, "h": 1, "i": 1}, "a") is True
       and share_allows({"a": 2, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1, "h": 1, "i": 1}, "a") is False, "no cluster above 20% (one each while fewer than 5)")
    # Row 209 (guard 441): the share rule fails only from N counted reads in 3 clusters; before that it prints.
    ok(share_findings({"a": 1})[0] == [], "1 check from 1 cluster passes")
    ok(share_findings({"a": 3, "b": 1})[0] == [] and "not enforced" in share_findings({"a": 3, "b": 1})[1][0], "4 checks, 3 from one cluster, print and pass (fewer than N)")
    ok(share_findings({"a": 5, "b": 1})[0] == [], "6 checks in 2 clusters print and pass (fewer than 3 clusters)")
    ok(len(share_findings({"a": 3, "b": 3, "c": 2, "d": 2})[0]) == 2, "10 checks in 4 clusters, 3 in one, fail")
    ok(share_findings({"a": 2, "b": 1, "c": 1, "d": 1, "e": 1, "f": 1, "g": 1, "h": 1, "i": 1})[0] == [], "10 checks, 2 in one, pass (20% exactly)")
    # Lapse: 30 days on, a checked read reads "ran, not re-checked".
    later = settle(load_records(d), now + datetime.timedelta(days=31))
    ok(next(r for r in later if r.get("operator") == "alice")["state"] == "ran, not re-checked", "a read lapses after 30 days")
    # Guard 442's lint.
    ok(lint_checked({"commit": "a", "image": "node:22", "command": "x", "runs": [1, 2, 3], "log_sha256": "h", "at": "t", "assertion": "s", "lapses_at": "l"}) == ["image digest"], "a checked record needs the image digest")
    # The board: Hive tools and outside entries, fewest reads then the longest wait.
    index = {"at": "2026-12-10T07:00:00Z", "agents": [{"agent": f"{chains.caip2(chains.BASE)}/erc721:0x3a21403499e05dd5109bf5ad708b790bf436300d/547", "tools": [{"bundle_id": "prf-547-demo-tool-0000001", "pinned_commit": "c" * 40, "state": "checked", "last_peer_rerun": {"at": "2026-11-30T00:00:00Z", "spend": {"usd": 0}}},
                                                                             {"bundle_id": "prf-547-other-0000002", "pinned_commit": "d" * 40, "state": "not checked yet"}]}]}
    recs = settle(load_records(d), now)
    b = board(index, seed, recs, now)
    ok([r["reads"] for r in b["rows"]] == sorted(r["reads"] for r in b["rows"]) and all(r["command"].startswith("gh workflow run hiveos-cross-rerun.yml -f target=") for r in b["rows"]), "the board's order and commands")
    ok(next(r for r in b["rows"] if r["target"] == "acme/tool")["reads"] == 1 and next(r for r in b["rows"] if r["target"] == "hivepunk-547/prf-547-demo-tool-0000001")["reads"] == 1, "reads per row")
    # Guard 441: the Lab's checked count against the records.
    fx[LAB_INDEX] = {"body": index}
    bad1, notes = weekly_check(ByteReader(fixtures=fx), d, now, replay_n=5, rng=random.Random(1))
    ok(not [x for x in bad1 if "checked tools" in x], f"the Lab's 1 checked tool matches the records: {bad1}")
    index2 = json.loads(json.dumps(index))
    index2["agents"][0]["tools"][1]["state"] = "checked"
    fx[LAB_INDEX] = {"body": index2}
    bad2, _ = weekly_check(ByteReader(fixtures=fx), d, now, replay_n=0)
    ok(any("the Lab shows 2, the records give 1" in x for x in bad2), f"a checked count the records do not give fails: {bad2}")
    ok(any("no checked state for them" in x for x in notes) and any(x.startswith("cost:") for x in notes), f"notes: {notes}")
    ok(not [x for x in bad1 if "replay" in x], f"replayed records hold: {bad1}")
    fx[f"{GH}/repos/alice/rr/actions/runs/1"]["body"]["head_sha"] = "f" * 40
    alice = next(r for r in recs if r.get("operator") == "alice")
    ok(replay(ByteReader(fixtures=fx), alice) == "the run's head commit or conclusion changed", "a replay notices a changed run")
    shutil.rmtree(d, ignore_errors=True)
    for x in bad:
        print("FAIL", x)
    print(f"cross_rerun_intake self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    now = datetime.datetime.now(datetime.timezone.utc)
    reader = ByteReader(token=os.environ.get("GITHUB_TOKEN"))
    if argv[:1] == ["--check"]:
        bad, notes = weekly_check(reader, ".", now)
        for n in notes:
            print(n)
        for b in bad:
            print("FAIL", b)
        print(f"cross_rerun check: {len(bad)} problems")
        return 1 if bad else 0
    if argv[:1] == ["board"]:
        b = write_board(reader, ".", now)
        print(f"board: {len(b['rows'])} rows")
        return 0
    if argv[:1] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    run_url = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
    got = run(reader, intake_run=run_url)
    if got is None:
        return 1
    b = write_board(reader, ".", now)
    print(f"{len(got)} second read(s) recorded; board: {len(b['rows'])} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
