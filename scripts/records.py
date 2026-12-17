#!/usr/bin/env python3
"""The agents' records, read from their public files (leftover rows of 4 Dec 2026, "Records, self-healing and checks").

One check a row, each on its own fixtures first. The host (the agents service) writes every file read here; a check
never runs an agent's code, needs no token and writes nothing.

    python3 scripts/records.py --self-test                     # every check's fixtures, no network
    python3 scripts/records.py CHECK --scouts DIR --trees DIR...  [--results DIR] [--now ISO]

DIR for --scouts is a checkout of HivemindOS-Agents/bee-scouts; each --trees DIR is a checkout of one agent repository
(hivepunk-<n>), its folder named so; --results is this repository's results/ folder.

  unfunded   B-unfunded-records. Each agent whose health file reads funding ok carries its record set: a judge record
             (work/*.judgement.json), a value review (reviews/*.json of kind value-review), reviews/outcomes-backfill.json,
             a "## Gotchas" section in LESSONS.md, the README line that names the account it publishes on, and a Claim
             line on every Picked or Building item. A visibility receipt over 8 days old with no outcome read fails,
             and so does any dataset the backfill names as overdue. Two funded agents that publish on one account fail
             (no token or account is shared between agents). An agent whose funding is not ok is skipped, by name.
  readers    B-73r. Every file in the agent trees matches a row of bee-scouts READERS.md; a file no row covers is an
             UNKNOWN host read. A row whose "Read by" is empty or says unknown is one too.
  finished   B-17r. A post written after the guard's ship time whose title says it finished something names a tool
             whose runner verdict passed; a tool under ARTIFACTS.md's Finished whose newest verdict is not passed is
             named.
  sources    B-15r. Every LESSONS.md failure line written after the guard's ship time carries "source: record-v1".
  monitor    B-04r1. MONITOR.md's Latest flags has a "Scan <date> UTC" line at most 24 hours old, and no template line.
  steps      B-02r. Every work note written after the guard's ship time carries its step record line: finish_reason,
             continuations, repair calls and cost (cost may read "not read").
  weekly     B-02r, B-28r, B-51r. bee-scouts costs/weekly/<YYYY-MM-DD>.md, its newest at most 8 days old, with a cost
             line per agent, the no-op steps line and the outside-fetch line.
  stale      B-35r. No item reads "Status: Building since <date>" more than 7 days ago without a work note naming it in
             those 7 days.
  playbook   B-25r2. Every "Lean on" line in PLAYBOOK.md cites an outcome: "(outcome <id>, <YYYY-MM-DD>)".
  format     B-03r. The format rules of a LESSONS.md line (title length, source, section order), each with its fixture;
             a rule with no fixture fails the self-test.
  verdicts   B-09r. A runner record keeps its own verdict title (passed, no_test, runner_error, assert_fail); only
             passed counts toward a bundle or Board entry, and a record that says passed on a run that did not succeed
             is named.
  licence    B-18r. Every tools/<tool>/ is covered by a licence: its own LICENSE file, or the root LICENSE with the
             README's coverage line; the root README's tools index names each tool's canonical artifact.
  skills     B-22r. bee-scouts skills/registry.json declares minimumSkills, and each agent's skills/ holds every one of
             them (an empty minimum passes; a run with no skill is still allowed, this only reads the pins).
  judge      B-24r2. The newest five-task judge test (bee-self-test judge-test/*.json) lists its model and five
             results, and that model is the one the agents' newest judgement files name; a different model means the
             test is due again.
  bixdaily   B-65r. bee-scouts builder-index/DAILY.md, the Hive Builder Index's one line a day ("- <YYYY-MM-DD> ·
             researched ..."), has a line for yesterday or the day before (the agents service writes a day's line at the
             next day's first Index tick), and no day twice.
  bixowner   B-65r, "a different owner reviews". Each bee-scouts builder-index/<id>.json (the shared record of a published
             entry) was reviewed by an agent other than its researcher whose holder differs from the researcher's
             (receipt.researcherOwner, receipt.reviewerOwner, which the agents service records at publish time; core
             agent-owner-check.ts is the rule). A record from before owners were recorded is counted in a NOTE, not
             failed: it is checked again under the owner rule at its next Index check.
  goal       B-36r. GOAL.md lint (core agent-opportunity.ts agentOppGoalLint's rules: source and first set present, a
             known source, a Done when that is not only "a dataset exists") and the 72-hour set-aside: an active goal
             first set more than 72 hours ago and not updated in 72 hours.

Exit 0: no finding. 1: findings (each printed FAIL). 2: an input could not be read at all (never a pass).
"""
import datetime
import glob
import json
import os
import re
import sys

UTC = datetime.timezone.utc
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


# ---- shared reading --------------------------------------------------------------------------------------------------

def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def read_json(path):
    text = read(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def agent_of(tree):
    m = re.search(r"hivepunk-(\d+)", os.path.basename(os.path.normpath(tree)))
    return m.group(1) if m else None


def parse_time(text):
    if not isinstance(text, str):
        return None
    text = text.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%MZ", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            pass
    return None


def ship(guard, ships=None):
    """A guard's ship time: from the fixture's own map, else scripts/guard_ship_times.json (guard_ship.py)."""
    if ships is not None:
        return ships.get(guard)
    import guard_ship
    return guard_ship.ship_time(guard)


def note_time(name):
    """work/<YYYY-MM-DD-HHMM>-<slug>.md → its UTC time, or None for other names."""
    m = re.match(r"^(\d{4}-\d\d-\d\d)-(\d\d)(\d\d)-", name)
    return datetime.datetime.strptime(f"{m.group(1)} {m.group(2)}:{m.group(3)}", "%Y-%m-%d %H:%M").replace(tzinfo=UTC) if m else None


def files_under(tree, sub):
    root = os.path.join(tree, sub)
    return sorted(os.listdir(root)) if os.path.isdir(root) else []


# ---- unfunded: B-unfunded-records --------------------------------------------------------------------------------------

PUBLISH_LINE = re.compile(r"(?im)^.*\bpublishes? (?:its )?datasets? on hugging face as `?([A-Za-z0-9][\w.-]*)`?")
RECEIPT_OUTCOME_DAYS = 8  # core agent-outcome-backfill.ts AGENT_OUTCOME_OVERDUE_MS: its +7 d read and a day of retries
CLAIMED = re.compile(r"^- Status: (Picked|Building) since", re.M)


def funding_ok(health):
    funding = (health or {}).get("funding")
    if isinstance(funding, dict):
        return funding.get("state") == "ok"
    return health is not None and health.get("needsFunding") is not True and health.get("status") != "paused"


def check_unfunded(trees, health_of, now):
    problems, skipped, accounts = [], [], {}
    for tree in trees:
        n = agent_of(tree)
        health = health_of(n)
        if health is None:
            problems.append(f"#{n}: its health file could not be read, so its funding state is unknown")
            continue
        if not funding_ok(health):
            skipped.append(f"#{n}: funding is not ok ({(health.get('funding') or {}).get('state', health.get('status'))}), its records are not required yet")
            continue
        if not [f for f in files_under(tree, "work") if f.endswith(".judgement.json")]:
            problems.append(f"#{n}: no judge record (work/*.judgement.json)")
        reviews = files_under(tree, "reviews")
        kinds = [(read_json(os.path.join(tree, "reviews", f)) or {}).get("kind") for f in reviews if f.endswith(".json")]
        if "value-review" not in kinds:
            problems.append(f"#{n}: no value review (reviews/*.json of kind value-review)")
        backfill = read_json(os.path.join(tree, "reviews", "outcomes-backfill.json"))
        if backfill is None:
            problems.append(f"#{n}: no reviews/outcomes-backfill.json")
        else:
            for item in backfill.get("overdue") or []:
                problems.append(f"#{n}: the outcome backfill names {item.get('repo', item) if isinstance(item, dict) else item} as overdue")
        for f in reviews:
            if not f.endswith("-visibility.json"):
                continue
            receipt = read_json(os.path.join(tree, "reviews", f)) or {}
            at = parse_time(receipt.get("at"))
            if at and now - at > datetime.timedelta(days=RECEIPT_OUTCOME_DAYS) and not receipt.get("outcomes"):
                problems.append(f"#{n}: reviews/{f} is {(now - at).days} days old with no outcome read")
        lessons = read(os.path.join(tree, "LESSONS.md")) or ""
        if not re.search(r"(?m)^## Gotchas\b", lessons):
            problems.append(f"#{n}: LESSONS.md has no '## Gotchas' section")
        readme = read(os.path.join(tree, "README.md")) or ""
        m = PUBLISH_LINE.search(readme)
        if not m:
            problems.append(f"#{n}: README.md does not name the Hugging Face account it publishes on")
        account = ((health.get("publishing") or {}).get("huggingface") if isinstance(health.get("publishing"), dict) else None) or (m.group(1) if m else None)
        if account:
            accounts.setdefault(account.lower(), []).append(n)
        board = read(os.path.join(tree, "OPPORTUNITIES.md")) or ""
        for block in re.split(r"(?m)^## ", board)[1:]:
            if CLAIMED.search(block) and not re.search(r"(?m)^- Claim: ", block):
                problems.append(f"#{n}: {block.split(' ', 1)[0]} is Picked or Building with no Claim line")
    for account, agents in sorted(accounts.items()):
        if len(agents) > 1:
            problems.append(f"agents {', '.join('#' + a for a in agents)} publish on one Hugging Face account ({account}): each needs its own account and token")
    return problems, skipped


# ---- readers: B-73r ----------------------------------------------------------------------------------------------------

def reader_rows(readers_md):
    rows = []
    for line in (readers_md or "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5 or cells[0] in ("Kind", "---") or set(cells[0]) <= {"-"}:
            continue
        for path in re.findall(r"`([^`]+)`", cells[1]) or [cells[1]]:
            for one in path.split(", "):
                rows.append((cells[0], one.strip(), cells[2]))
    return rows


def path_pattern(path):
    out = ""
    for part in re.split(r"(<[^>]+>|\*\*|\*)", path):
        if part == "**":  # any depth: tools/<tool>/** is every file under a tool's folder
            out += r".+"
        elif part == "*" or (part.startswith("<") and part.endswith(">")):
            out += r"[^/]+" if part != "<ext>" else r"[A-Za-z0-9]+"
        else:
            out += re.escape(part)
    return re.compile(rf"^{out}$")


def check_readers(readers_md, files):
    """`files`: (agent, path) pairs from the agent trees. Problems name each UNKNOWN kind once with a sample."""
    rows = reader_rows(readers_md)
    if not rows:
        return ["READERS.md has no rows"], 0
    problems = [f"READERS.md row {kind} ({path}) has no reader named" for kind, path, by in rows if not by or re.search(r"\bunknown\b", by, re.I)]
    patterns = [path_pattern(path) for kind, path, by in rows if not path.startswith("bee-scouts ")]
    unknown = {}
    for agent, path in files:
        if not any(p.match(path) for p in patterns):
            parts = path.split("/")
            key = path if len(parts) == 1 else f"{parts[0]}/<tool>/…" if parts[0] == "tools" and len(parts) > 2 else f"{parts[0]}/…"
            unknown.setdefault(key, (agent, path))
    for key, (agent, path) in sorted(unknown.items()):
        problems.append(f"UNKNOWN host read: {key} (e.g. hivepunk-{agent}/{path}) matches no READERS.md row")
    return problems, len(unknown)


def tree_files(tree):
    out = []
    for root, dirs, names in os.walk(tree):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in names:
            out.append(os.path.relpath(os.path.join(root, name), tree).replace(os.sep, "/"))
    return out


# ---- finished: B-17r -----------------------------------------------------------------------------------------------------

FINISHED_CLAIM = re.compile(r"\b(?:finish(?:ed)?|complet(?:ed|e)|done)\b", re.I)  # core bee-site.ts BEE_SITE_FINISHED_CLAIM
TOOL_LINK = re.compile(r"/tools/([A-Za-z0-9._-]+)")


def verdict_of(results, agent, tool):
    record = results(agent, tool)
    return (record or {}).get("verdict") if isinstance(record, dict) else None


def check_finished(trees, results, since):
    problems = []
    for tree in trees:
        n = agent_of(tree)
        for name in files_under(tree, "posts"):
            m = re.match(r"^(\d{4}-\d\d-\d\d)-", name)
            text = read(os.path.join(tree, "posts", name)) or ""
            front = re.search(r"(?m)^(?:title:\s*|# )(.+)$", text)
            title = front.group(1) if front else text.strip().split("\n", 1)[0]
            at = parse_time(m.group(1)) if m else None
            if not at or at < since.replace(hour=0, minute=0, second=0, microsecond=0) or not FINISHED_CLAIM.search(title):
                continue
            tools = TOOL_LINK.findall(text)
            if tools and not any(verdict_of(results, n, t) == "passed" for t in tools):
                problems.append(f"#{n}: posts/{name} says it finished ({title[:80]!r}) but no tool it names has a passed verdict")
        artifacts = read(os.path.join(tree, "ARTIFACTS.md")) or ""
        part = re.split(r"(?m)^## ", artifacts)
        finished = next((p for p in part if p.lower().startswith("finished")), "")
        for tool in sorted(set(TOOL_LINK.findall(finished))):
            v = verdict_of(results, n, tool)
            if v is not None and v != "passed":
                problems.append(f"#{n}: ARTIFACTS.md lists tools/{tool} under Finished, and its newest runner verdict is {v}")
    return problems


# ---- sources: B-15r ------------------------------------------------------------------------------------------------------

LESSON_LINE = re.compile(r"^- (?:Failed|Skipped \((?:rule held|held play)\)): .*? · (\d{4}-\d\d-\d\d \d\d:\d\d) UTC\b.*$", re.M)


def check_sources(lessons_by_agent, since):
    problems = []
    for n, text in sorted(lessons_by_agent.items()):
        body = next((p for p in re.split(r"(?m)^## ", text or "") if p.startswith("Failures")), "")
        for m in LESSON_LINE.finditer(body):
            at = parse_time(m.group(1))
            if at and at > since and "source: record-v1 " not in m.group(0):
                problems.append(f"#{n}: a LESSONS.md line of {m.group(1)} UTC has no 'source: record-v1' line: {m.group(0)[:100]}")
    return problems


# ---- monitor: B-04r1 -----------------------------------------------------------------------------------------------------

SCAN_LINE = re.compile(r"(?m)^Scan (\d{4}-\d\d-\d\d \d\d:\d\d) UTC\b")
SCAN_TEMPLATE = re.compile(r"(?m)^Scan <YYYY-MM-DD HH:MM> UTC")


def check_monitor(text, now, hours=24):
    if text is None:
        return None
    latest = text.split("## Latest flags", 1)[1] if "## Latest flags" in text else ""
    problems = []
    if not latest:
        return ["MONITOR.md has no Latest flags section"]
    if SCAN_TEMPLATE.search(latest):
        problems.append("MONITOR.md's Latest flags still holds the template line 'Scan <YYYY-MM-DD HH:MM> UTC'")
    times = [parse_time(t) for t in SCAN_LINE.findall(latest)]
    times = [t for t in times if t]
    if not times:
        problems.append("MONITOR.md's Latest flags has no dated 'Scan <date> UTC' line")
    elif now - max(times) > datetime.timedelta(hours=hours):
        problems.append(f"MONITOR.md's newest scan line is from {max(times):%Y-%m-%d %H:%M} UTC, over {hours} hours ago")
    return problems


# ---- steps: B-02r ------------------------------------------------------------------------------------------------------

STEP_RECORD = re.compile(r"(?m)^Step record: finish_reason (\S+?), continuations (\d+), repair calls (\d+), cost (\$\d+(?:\.\d+)?|not read)\.?$")


def check_steps(notes, since):
    """`notes`: (agent, name, text). A note after `since` without its step record line is named."""
    problems = []
    for n, name, text in notes:
        at = note_time(name)
        if at and at > since and not STEP_RECORD.search(text or ""):
            problems.append(f"#{n}: work/{name} has no 'Step record:' line (finish_reason, continuations, repair calls, cost)")
    return problems


# ---- weekly: B-02r, B-28r, B-51r ---------------------------------------------------------------------------------------

def check_weekly(names, read_file, now, days=8):
    dated = sorted(n for n in names if re.match(r"^\d{4}-\d\d-\d\d\.md$", n))
    if not dated:
        return ["bee-scouts costs/weekly/ has no weekly cost file"]
    newest = dated[-1]
    at = parse_time(newest[:10])
    problems = []
    if now - at > datetime.timedelta(days=days):
        problems.append(f"the newest weekly cost file, costs/weekly/{newest}, is over {days} days old")
    text = read_file(newest) or ""
    if not re.search(r"(?m)^- #\d+: Last 7 days: ", text):
        problems.append(f"costs/weekly/{newest} has no per-agent cost line")
    if not re.search(r"(?mi)^- #\d+: .*\bno-op steps? \d+, \d+ tokens", text):
        problems.append(f"costs/weekly/{newest} has no no-op steps line (B-51r)")
    if not re.search(r"(?m)^Outside fetch clients, last 7 days: \d+", text):
        problems.append(f"costs/weekly/{newest} has no outside-fetch line (B-28r)")
    return problems


# ---- stale: B-35r --------------------------------------------------------------------------------------------------------

BUILDING = re.compile(r"(?m)^## (opp-[\w-]+) ·[^\n]*\n(?:(?!^## )[\s\S])*?^- Status: Building since (\d{4}-\d\d-\d\d)")


def check_stale(board, notes, now, days=7):
    """`notes`: (name, text) of its work notes. A Building item older than `days` with no note naming it inside them."""
    problems = []
    for m in BUILDING.finditer(board or ""):
        opp, since = m.group(1), parse_time(m.group(2))
        if not since or now - since <= datetime.timedelta(days=days):
            continue
        recent = [t for name, t in notes if (note_time(name) or since) > now - datetime.timedelta(days=days) and opp in (t or "")]
        if not recent:
            problems.append(f"{opp} reads Building since {m.group(2)} with no step naming it in {days} days")
    return problems


# ---- playbook: B-25r2 ------------------------------------------------------------------------------------------------------

CITE = re.compile(r"\(outcome [\w.:/-]+, \d{4}-\d\d-\d\d\)")


def check_playbook(n, text):
    part = next((p for p in re.split(r"(?m)^## ", text or "") if p.startswith("Lean on")), "")
    return [f"#{n}: a Lean on line cites no outcome: {line[2:90]!r}" for line in part.splitlines() if line.startswith("- ") and not CITE.search(line)]


# ---- format: B-03r -------------------------------------------------------------------------------------------------------

TITLE_MAX = 90  # the "title was over 90 characters" rule (HB-040)
SECTION_ORDER = ["Failures", "Gotchas"]


def failures_part(text):
    return next((p for p in re.split(r"(?m)^## ", text or "") if p.startswith("Failures")), "")


def rule_title(text):
    out = []
    for line in failures_part(text).splitlines():
        m = re.match(r"^- (?:Failed|Skipped \((?:rule held|held play)\)): (.*?) · Reason:", line)
        if m and len(m.group(1)) > TITLE_MAX:
            out.append(f"a step title over {TITLE_MAX} characters: {m.group(1)[:60]!r}")
    return out


def rule_source(text):
    return [f"a failure line with no source: {line[:70]!r}" for line in failures_part(text).splitlines()
            if re.match(r"^- (?:Failed|Skipped \((?:rule held|held play)\)): ", line) and " · source: " not in line]


def rule_sections(text):
    seen = [h for h in re.findall(r"(?m)^## (\w+)", text or "") if h in SECTION_ORDER]
    return [] if seen == sorted(seen, key=SECTION_ORDER.index) else [f"sections out of order: {', '.join(seen)} (expected {', '.join(SECTION_ORDER)})"]


FORMAT_RULES = {"title-length": rule_title, "source": rule_source, "section-order": rule_sections}
# One bad and one good LESSONS.md per rule. A rule added above with no fixture here fails the self-test (B-03r's guard).
FORMAT_FIXTURES = {
    "title-length": ("## Failures\n\n- Failed: " + "x" * 91 + " · Reason: r · 2026-12-05 06:00 UTC · source: record-v1 a · sha 1\n",
                     "## Failures\n\n- Failed: Build a tool · Reason: r · 2026-12-05 06:00 UTC · source: record-v1 a · sha 1\n"),
    "source": ("## Failures\n\n- Failed: Build a tool · Reason: r · 2026-12-05 06:00 UTC · lesson L1\n",
               "## Failures\n\n- Failed: Build a tool · Reason: r · 2026-12-05 06:00 UTC · source: record-v1 a · sha 1\n"),
    "section-order": ("# Lessons\n\n## Gotchas (what sites did)\n\n## Failures\n", "# Lessons\n\n## Failures\n\n## Gotchas (what sites did)\n"),
}


def check_format(lessons_by_agent):
    return [f"#{n}: {rule}: {p}" for n, text in sorted(lessons_by_agent.items()) for rule, fn in FORMAT_RULES.items() for p in fn(text)]


# ---- verdicts: B-09r -----------------------------------------------------------------------------------------------------

def verdict_title(record):
    """A runner record's own title: passed only on a successful run whose verdict is passed; otherwise what went wrong."""
    verdict, result = record.get("verdict"), record.get("result")
    if result == "success" and verdict == "passed":
        return "passed"
    if verdict in ("none", None) and (record.get("runtime_ran") is False or "no self_test" in str(record.get("tail") or "").lower()):
        return "no_test"
    if result not in ("success", "failure") or verdict in ("lost", "none", None):
        return "runner_error"
    return "assert_fail"


def counts(record):
    return verdict_title(record) == "passed"


def check_verdicts(records):
    return [f"{name}: verdict reads passed on a run that ended {r.get('result')!r}" for name, r in records
            if r.get("verdict") == "passed" and r.get("result") != "success"]


# ---- licence: B-18r ------------------------------------------------------------------------------------------------------

COVERAGE_LINE = re.compile(r"(?im)^.*\bLICENSE\b.*\bcovers every (?:folder|tool) under tools/")
CANONICAL = re.compile(r"(?im)canonical artifact")


def check_licence(n, tree):
    problems = []
    has_root = any(os.path.exists(os.path.join(tree, f)) for f in ("LICENSE", "LICENSE.md", "LICENCE", "COPYING"))
    readme = read(os.path.join(tree, "README.md")) or ""
    covered = has_root and bool(COVERAGE_LINE.search(readme))
    for tool in files_under(tree, "tools"):
        path = os.path.join(tree, "tools", tool)
        if not os.path.isdir(path):
            continue
        own = any(re.match(r"(?i)^(licen[sc]e|copying)", f) for f in os.listdir(path))
        if not own and not covered:
            problems.append(f"#{n}: tools/{tool} is not covered: no LICENSE of its own and no root coverage line in README.md")
        line = next((l for l in readme.splitlines() if f"./tools/{tool}/" in l), None)
        if line is not None and not CANONICAL.search(line):
            problems.append(f"#{n}: README.md's tools index line for tools/{tool} names no canonical artifact")
    return problems


# ---- skills: B-22r -------------------------------------------------------------------------------------------------------

def check_skills(registry, pins_of):
    if not isinstance(registry, dict):
        return ["skills/registry.json could not be read"]
    minimum = registry.get("minimumSkills")
    if not isinstance(minimum, list):
        return ["skills/registry.json declares no minimumSkills"]
    return [f"#{n}: skills/ lacks the minimum skill {slug}" for n, pins in sorted(pins_of.items()) for slug in minimum if slug not in pins]


# ---- judge: B-24r2 -------------------------------------------------------------------------------------------------------

def check_judge(tests, judge_models):
    """`tests`: (name, doc) of judge-test files; `judge_models`: models named by the agents' newest judgement files."""
    if not tests:
        return ["no five-task judge test file (judge-test/*.json)"]
    name, doc = sorted(tests)[-1]
    problems = []
    model, results = (doc or {}).get("model"), (doc or {}).get("results")
    if not model:
        problems.append(f"judge-test/{name} names no model")
    if not isinstance(results, list) or len(results) != 5 or any(r.get("hit") not in (True, False) for r in results):
        problems.append(f"judge-test/{name} does not hold five results, each a hit or a miss")
    current = sorted(m for m in judge_models if m)
    if model and current and model not in current:
        problems.append(f"judge-test/{name} ran on {model}; the judge now runs on {', '.join(current)}: run the test again")
    return problems


# ---- bixdaily: B-65r ---------------------------------------------------------------------------------------------------

DAILY_LINE = re.compile(r"(?m)^- (\d{4}-\d\d-\d\d) · researched \d+")


def check_bixdaily(text, now, days=2):
    """The daily line's freshness: the newest line's day at most `days` calendar days before `now`'s day."""
    if text is None:
        return ["bee-scouts builder-index/DAILY.md does not exist"]
    seen = DAILY_LINE.findall(text)
    if not seen:
        return ["bee-scouts builder-index/DAILY.md has no daily line"]
    problems = []
    newest = max(seen)
    if (now.date() - parse_time(newest).date()).days > days:
        problems.append(f"the newest Builder Index daily line is for {newest}, over {days} days before {now.date().isoformat()}")
    twice = sorted({d for d in seen if seen.count(d) > 1})
    if twice:
        problems.append(f"builder-index/DAILY.md has more than one line for {', '.join(twice)}")
    return problems


# ---- bixowner: B-65r ------------------------------------------------------------------------------------------------------

OWNER_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")


def check_bixowner(records):
    """`records`: (file name, parsed JSON) for each bee-scouts builder-index/<id>.json. Findings: a review by its own
    researcher, or by an agent whose recorded holder is the researcher's. Also returns the names of reviewed records that
    carry no owners (published before the agents service recorded them)."""
    problems, unrecorded = [], []
    for name, doc in records:
        if not isinstance(doc, dict):
            problems.append(f"builder-index/{name} is not a JSON object")
            continue
        receipt = doc.get("receipt") if isinstance(doc.get("receipt"), dict) else {}
        researcher = doc.get("researchedBy")
        reviewer = doc.get("reviewedBy") or receipt.get("agent")
        if not reviewer:
            continue
        if str(reviewer) == str(researcher):
            problems.append(f"builder-index/{name}: #{reviewer} reviewed its own research")
            continue
        mine, theirs = receipt.get("researcherOwner"), receipt.get("reviewerOwner")
        if not (isinstance(mine, str) and OWNER_ADDRESS.match(mine) and isinstance(theirs, str) and OWNER_ADDRESS.match(theirs)):
            unrecorded.append(name)
            continue
        if mine.lower() == theirs.lower():
            problems.append(f"builder-index/{name}: #{reviewer} reviewed #{researcher}'s research with the same owner ({mine.lower()}); a same-owner review never counts")
    return problems, unrecorded


# ---- goal: B-36r ---------------------------------------------------------------------------------------------------------

GOAL_SOURCE = re.compile(r"^((explore-)?opp-\d+-\d+|(explore-)?opp-[\w-]+|repair-[\w.-]+|mission-[\w.-]+|maintenance)$")
GOAL_STUCK = datetime.timedelta(hours=72)  # core AGENT_OPP_T.goalStuck


def goal_lint(markdown):
    """core agent-opportunity.ts agentOppGoalLint, rule for rule."""
    errors = []
    source = re.search(r"(?m)^source:\s*(\S+)\s*$", markdown or "")
    first = re.search(r"(?m)^first set:\s*(\S+)\s*$", markdown or "")
    if not source:
        errors.append("GOAL.md has no 'source:' line")
    if not first or not parse_time(first.group(1).replace("+00:00", "Z")):
        errors.append("GOAL.md has no 'first set:' date")
    if source and not GOAL_SOURCE.match(source.group(1)):
        errors.append("source: is not opp-…, repair-…, mission-… or maintenance")
    done = re.search(r"(?im)^##\s*Done when\s*\n+([^\n#][^\n]*)", markdown or "")
    done = done.group(1) if done else ""
    if re.search(r"\b(dataset|it|page)\b[^.]*\b(exists?|is live|is published)\b", done, re.I) and not re.search(r"outside|runner|self-test|outcome|signal|passing|passes", done, re.I):
        errors.append("Done when is only 'a dataset exists'")
    return errors


def goal_stuck(markdown, now, health=None):
    # Only the activity clock stops. Keep linting the file and never infer a
    # pause from a missing health record or an unknown state.
    if isinstance(health, dict):
        funding = health.get("funding")
        if (health.get("needsFunding") is True or health.get("status") in ("paused", "needs_funding")
                or isinstance(funding, dict) and funding.get("state") in ("paused", "needs_funding")):
            return []
    status = re.search(r"(?m)^status:\s*(\S+)", markdown or "")
    first = re.search(r"(?m)^first set:\s*(\S+)", markdown or "")
    updated = re.search(r"(?m)^updated:\s*(\S+)", markdown or "")
    if not status or status.group(1) != "active" or not first:
        return []
    first_at, updated_at = parse_time(first.group(1)), parse_time(updated.group(1)) if updated else None
    if first_at and now - first_at > GOAL_STUCK and (updated_at is None or now - updated_at > GOAL_STUCK):
        return [f"an active goal first set {first.group(1)} with no update in 72 hours is not set aside"]
    return []


# ---- the fixtures --------------------------------------------------------------------------------------------------------

def self_test():
    import shutil
    import tempfile
    bad = []
    now = datetime.datetime(2026, 12, 5, 6, 30, tzinfo=UTC)
    since = datetime.datetime(2026, 12, 5, 0, 0, tzinfo=UTC)

    def expect(name, got, want):
        if bool(got) != want:
            bad.append(f"{name}: wanted {'a finding' if want else 'none'}, got {got}")

    root = tempfile.mkdtemp(prefix="records-")
    try:
        def tree(n, files):
            base = os.path.join(root, f"hivepunk-{n}")
            for rel, text in files.items():
                path = os.path.join(base, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text if isinstance(text, str) else json.dumps(text))
            return base

        full = {
            "work/s1.judgement.json": {"model": "m"},
            "reviews/2026-12-04-x.json": {"kind": "value-review"},
            "reviews/outcomes-backfill.json": {"overdue": []},
            "reviews/2026-11-20-d-visibility.json": {"at": "2026-11-20T00:00:00Z", "outcomes": [{"checkpoint": "7d"}]},
            "LESSONS.md": "# Lessons\n\n## Failures\n\n## Gotchas (what sites did)\n",
            "README.md": "# HivePunk\n\nIt publishes its datasets on Hugging Face as `hivepunk-86-abc`.\n",
            "OPPORTUNITIES.md": "# x\n\n## opp-86-1 · t\n\n- Status: Building since 2026-12-04\n- Claim: held by agent 86 until 2026-12-07T00:00 UTC\n",
        }
        ok = {"funding": {"state": "ok"}}
        a = tree("86", full)
        expect("unfunded: a full record set", check_unfunded([a], lambda n: ok, now)[0], False)
        b = tree("667", {**full, "README.md": "# x\n", "LESSONS.md": "## Failures\n"})
        p, _ = check_unfunded([b], lambda n: ok, now)
        expect("unfunded: no README account line and no Gotchas", len(p) == 2, True)
        p, skipped = check_unfunded([b], lambda n: {"funding": {"state": "paused"}}, now)
        expect("unfunded: an agent paused for funding is skipped", p or not skipped, False)
        c = tree("21", {**full, "reviews/2026-11-20-d-visibility.json": {"at": "2026-11-20T00:00:00Z", "outcomes": []}})
        expect("unfunded: a receipt 15 days old with no outcome", check_unfunded([c], lambda n: ok, now)[0], True)
        d = tree("65", {**full, "README.md": full["README.md"]})
        p, _ = check_unfunded([a, d], lambda n: ok, now)
        expect("unfunded: two agents on one publishing account", any("one Hugging Face account" in x for x in p), True)
        e = tree("91", {**full, "OPPORTUNITIES.md": "## opp-91-2 · t\n\n- Status: Picked since 2026-12-04\n"})
        expect("unfunded: a Picked item with no Claim line", check_unfunded([e], lambda n: ok, now)[0], True)
        expect("unfunded: an unread health file", check_unfunded([a], lambda n: None, now)[0], True)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    readers = "| Kind | Path | Read by | When | Written by |\n|---|---|---|---|---|\n| LESSONS | `LESSONS.md` | none | — | host |\n| work notes | `work/<minute>-<slug>.md` | host: x | y | host |\n| watchdog | `watchdog/latest.json, watchdog/log/<day>.jsonl` | none | — | host |\n"
    expect("readers: every file has a row", check_readers(readers, [("1", "LESSONS.md"), ("1", "work/2026-x.md"), ("1", "watchdog/log/2026-12-01.jsonl")])[0], False)
    p, unknown = check_readers(readers, [("1", "LESSONS.md"), ("1", "research/a.md"), ("1", "research/b.md")])
    expect("readers: research/ has no row (one UNKNOWN kind)", unknown == 1 and p, True)
    expect("readers: a row read by 'unknown'", check_readers(readers.replace("host: x", "unknown"), [])[0], True)
    deep = readers + "| tool files | `tools/<tool>/**` | host: x | y | agent |\n"
    expect("readers: tools/<tool>/** covers a file at any depth", check_readers(deep, [("1", "tools/t/app/fixtures/sample/cli.out"), ("1", "tools/t/README.md")])[0], False)
    expect("readers: tools/<tool>/** does not cover the top", check_readers(deep, [("1", "tools/README.md")])[1], 1)

    root = tempfile.mkdtemp(prefix="records-")
    try:
        def tree2(files):
            base = os.path.join(root, "hivepunk-632")
            for rel, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(base, rel)), exist_ok=True)
                open(os.path.join(base, rel), "w").write(text)
            return base
        t = tree2({"posts/2026-12-05-a.md": "# I finished Build a small tool: see https://github.com/x/hivepunk-632/tree/main/tools/t1\n",
                   "ARTIFACTS.md": "# A\n\n## Finished\n\n- [t2](https://github.com/x/hivepunk-632/tree/main/tools/t2)\n"})
        verdicts = {"t1": "failed", "t2": "passed"}
        res = lambda n, tool: {"verdict": verdicts.get(tool)} if tool in verdicts else None
        expect("finished: a finished post whose tool failed", check_finished([t], res, since), True)
        verdicts["t1"] = "passed"
        expect("finished: a finished post whose tool passed", check_finished([t], res, since), False)
        verdicts["t2"] = "failed"
        expect("finished: a Finished tool whose newest verdict failed", check_finished([t], res, since), True)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    line = "- Failed: Build a tool · Reason: r · 2026-12-05 05:00 UTC · source: {} · sha 1 · Went to: repair"
    expect("sources: a new line with a record-v1 source", check_sources({"1": "## Failures\n\n" + line.format("record-v1 its log at x")}, since), False)
    expect("sources: a new line with the old source", check_sources({"1": "## Failures\n\n" + line.format("its log at x")}, since), True)
    expect("sources: an old line before the ship time", check_sources({"1": "## Failures\n\n" + line.format("its log").replace("2026-12-05", "2026-12-01")}, since), False)

    monitor = "# M\n\n## Latest flags\n\nThe daily sweep writes its block here.\n\n```\nScan 2026-12-05 06:00 UTC (daily sweep)\n#1: pass\n```\n"
    expect("monitor: a scan line 30 minutes old", check_monitor(monitor, now), False)
    expect("monitor: a scan line 2 days old", check_monitor(monitor.replace("12-05 06:00", "12-03 06:00"), now), True)
    expect("monitor: the template line is still there", check_monitor(monitor + "\n```\nScan <YYYY-MM-DD HH:MM> UTC\n```\n", now), True)
    expect("monitor: no scan line at all", check_monitor("## Latest flags\n\nSweep 2026-12-05 06:00 UTC\n", now), True)

    rec = "Step record: finish_reason stop, continuations 0, repair calls 1, cost $0.0131."
    expect("steps: a new note with its step record", check_steps([("1", "2026-12-05-0100-x.md", "# x\n\n" + rec + "\n")], since), False)
    expect("steps: cost not read is allowed", check_steps([("1", "2026-12-05-0100-x.md", rec.replace("$0.0131", "not read") + "\n")], since), False)
    expect("steps: a new note with no step record", check_steps([("1", "2026-12-05-0100-x.md", "# x\n\nThought with m: tokens not reported.\n")], since), True)
    expect("steps: an old note is not judged", check_steps([("1", "2026-12-04-0100-x.md", "# x\n")], since), False)

    week = "# Costs\n\n- #547: Last 7 days: 120 steps, $3.10 known. No-op steps 4, 0 tokens.\n\nOutside fetch clients, last 7 days: 0 (served-skills/catalog.json at 2026-12-07T06:00Z)\n"
    expect("weekly: a fresh file with all three lines", check_weekly(["2026-11-30.md"], lambda n: week, now), False)
    expect("weekly: the newest file is 15 days old", check_weekly(["2026-11-20.md"], lambda n: week, now), True)
    expect("weekly: no outside-fetch line", check_weekly(["2026-11-30.md"], lambda n: week.split("Outside")[0], now), True)
    expect("weekly: no file", check_weekly([], lambda n: None, now), True)

    daily = "# Hive Builder Index: one line a day\n\n- 2026-12-03 · researched 0 · reviewed 0 · sent back 0 · team #86\n- 2026-12-04 · researched 1 (aerodrome) · reviewed 0 · sent back 0 · team #86, #547\n"
    expect("bixdaily: yesterday's line is there", check_bixdaily(daily, now), False)
    expect("bixdaily: the day before yesterday's is the newest, before the day's first tick", check_bixdaily(daily.rsplit("- 2026-12-04", 1)[0], now), False)
    expect("bixdaily: the newest line is three days old", check_bixdaily(daily.rsplit("- 2026-12-04", 1)[0], now + datetime.timedelta(days=1)), True)
    expect("bixdaily: one day twice", check_bixdaily(daily + "- 2026-12-04 · researched 0 · reviewed 0 · sent back 0 · team #86\n", now), True)
    expect("bixdaily: no file", check_bixdaily(None, now), True)
    expect("bixdaily: a file with no line", check_bixdaily("# Hive Builder Index: one line a day\n", now), True)

    a_owner, b_owner = "0x6510f321bb6c53b60882016f0ed1cea830fdcf08", "0x18388030512c997a1f5dba692dd682297c387c19"
    reviewed = {"id": "virtuals-protocol", "researchedBy": "547", "reviewedBy": "86", "receiptHash": "0x" + "a" * 64,
                "receipt": {"agent": "86", "lineAt": 1, "file": None, "researcherOwner": a_owner, "reviewerOwner": b_owner}}
    same = {**reviewed, "reviewedBy": "632", "receipt": {**reviewed["receipt"], "agent": "632", "reviewerOwner": a_owner.upper().replace("0X", "0x")}}
    expect("bixowner: a reviewer of another owner", check_bixowner([("virtuals-protocol.json", reviewed)])[0], False)
    expect("bixowner: the only other reviewer shares the owner (letter case aside)", check_bixowner([("virtuals-protocol.json", same)])[0], True)
    expect("bixowner: its researcher reviewed it", check_bixowner([("x.json", {**reviewed, "reviewedBy": "547"})])[0], True)
    old_record = {k: v for k, v in reviewed.items() if k != "receipt"}
    p, unrecorded = check_bixowner([("old.json", {**old_record, "receipt": {"agent": "86", "lineAt": 1, "file": None}})])
    expect("bixowner: a record from before owners were recorded is noted, not failed", p, False)
    expect("bixowner: and it is counted", unrecorded == ["old.json"], True)
    expect("bixowner: a record that is not JSON", check_bixowner([("bad.json", None)])[0], True)

    board = "## opp-1-1 · a\n\n- Status: Building since 2026-11-20\n- Claim: x\n\n## opp-1-2 · b\n\n- Status: Building since 2026-12-04\n"
    expect("stale: Building 15 days with no step", check_stale(board, [], now), True)
    expect("stale: Building 15 days with a step this week", check_stale(board, [("2026-12-03-1000-x.md", "work on opp-1-1")], now), False)
    expect("stale: Building 1 day", check_stale(board.split("## opp-1-2")[0].replace("11-20", "12-04"), [], now), False)

    pb = "## Lean on\n\n- Build a tool and test it (outcome prf-547-x-1, 2026-12-01)\n\n## Avoid\n\n- y\n"
    expect("playbook: a cited Lean on line", check_playbook("547", pb), False)
    expect("playbook: an uncited Lean on line", check_playbook("547", pb.replace(" (outcome prf-547-x-1, 2026-12-01)", "")), True)

    for rule, fn in FORMAT_RULES.items():
        if rule not in FORMAT_FIXTURES:
            bad.append(f"format: rule {rule} has no fixture (B-03r: a new format rule needs one)")
            continue
        worse, good = FORMAT_FIXTURES[rule]
        expect(f"format: {rule} bad fixture", fn(worse), True)
        expect(f"format: {rule} good fixture", fn(good), False)

    no_test = {"result": "failure", "verdict": "none", "runtime_ran": False, "tail": "no self_test.py"}
    runner_error = {"result": "cancelled", "verdict": "lost"}
    assert_fail = {"result": "failure", "verdict": "failed"}
    passed = {"result": "success", "verdict": "passed"}
    for name, r, want in (("no_test", no_test, "no_test"), ("runner_error", runner_error, "runner_error"), ("assert_fail", assert_fail, "assert_fail"), ("passed", passed, "passed")):
        if verdict_title(r) != want:
            bad.append(f"verdicts: a {name} record's title is {verdict_title(r)}")
        if counts(r) != (want == "passed"):
            bad.append(f"verdicts: a {name} record {'counts' if counts(r) else 'does not count'} toward a bundle")
    expect("verdicts: passed on a failed run", check_verdicts([("x.json", {"result": "failure", "verdict": "passed"})]), True)
    expect("verdicts: passed on a successful run", check_verdicts([("x.json", passed)]), False)

    root = tempfile.mkdtemp(prefix="records-")
    try:
        base = os.path.join(root, "hivepunk-632")
        for rel, text in {"LICENSE": "MIT", "tools/a/README.md": "a", "tools/b/LICENSE": "x", "tools/b/README.md": "b",
                          "README.md": "The LICENSE at the root covers every folder under tools/, unless a tool has its own.\n\n- [`a`](./tools/a/): canonical artifact: https://x\n- [`b`](./tools/b/): canonical artifact: its own LICENSE\n"}.items():
            os.makedirs(os.path.dirname(os.path.join(base, rel)), exist_ok=True)
            open(os.path.join(base, rel), "w").write(text)
        expect("licence: covered by the root line and its own", check_licence("632", base), False)
        open(os.path.join(base, "README.md"), "w").write("- [`a`](./tools/a/): x\n")
        expect("licence: no coverage line and no canonical artifact", len(check_licence("632", base)) == 2, True)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    expect("skills: every agent pins the minimum", check_skills({"minimumSkills": ["a"]}, {"1": {"a", "b"}}), False)
    expect("skills: an empty minimum passes", check_skills({"minimumSkills": []}, {"1": set()}), False)
    expect("skills: an agent lacks a minimum skill", check_skills({"minimumSkills": ["a"]}, {"1": {"b"}}), True)
    expect("skills: no minimumSkills declared", check_skills({"skills": []}, {}), True)

    five = {"model": "meta/muse-ember", "results": [{"hit": True}] * 4 + [{"hit": False}]}
    expect("judge: five results on the current model", check_judge([("2026-12-05.json", five)], {"meta/muse-ember"}), False)
    expect("judge: the judge model changed", check_judge([("2026-12-05.json", five)], {"other/model"}), True)
    expect("judge: four results", check_judge([("2026-12-05.json", {**five, "results": five["results"][:4]})], set()), True)
    expect("judge: no test file", check_judge([], set()), True)

    goal = "status: active\nupdated: 2026-12-04T15:44:30Z\nsource: opp-547-1227\nfirst set: 2026-12-04T15:44:30Z\n\n## Done when\nIts self-test passes in the runner and the link answers.\n"
    expect("goal: a good GOAL.md", goal_lint(goal) + goal_stuck(goal, now), False)
    expect("goal: no source line", goal_lint(goal.replace("source: opp-547-1227\n", "")), True)
    expect("goal: no first set", goal_lint(goal.replace("first set:", "set:")), True)
    expect("goal: an unknown source", goal_lint(goal.replace("opp-547-1227", "whim")), True)
    expect("goal: Done when only a dataset exists", goal_lint(goal.replace("Its self-test passes in the runner and the link answers.", "The dataset exists on the hub.")), True)
    expect("goal: active 4 days with no update", goal_stuck(goal.replace("2026-12-04T15", "2026-12-01T15"), now), True)
    old = goal.replace("2026-12-04T15", "2026-12-01T15")
    expect("goal: no progress expected while paused", goal_stuck(old, now, {"funding": {"state": "needs_funding"}}), False)
    expect("goal: funded and stale", goal_stuck(old, now, {"funding": {"state": "ok"}}), True)
    expect("goal: unknown funding is not paused", goal_stuck(old, now, {}), True)
    expect("goal: set aside is not stuck", goal_stuck(goal.replace("2026-12-04T15", "2026-12-01T15").replace("active", "dropped"), now), False)

    for line in bad:
        print("FAIL", line)
    print(f"records: {'all fixtures pass' if not bad else f'{len(bad)} fixture(s) failed'}")
    return 1 if bad else 0


# ---- live ----------------------------------------------------------------------------------------------------------------

def args_of(argv):
    out = {"trees": [], "scouts": None, "results": None, "now": None, "tests": None}
    key = None
    for arg in argv:
        if arg in ("--trees", "--scouts", "--results", "--now", "--tests"):
            key = arg[2:]
            continue
        if key == "trees":
            out["trees"].append(arg)
        elif key:
            out[key] = arg
            key = None
    return out


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    check, opts = argv[0], args_of(argv[1:])
    now = parse_time(opts["now"]) if opts["now"] else datetime.datetime.now(UTC)
    trees = [t for t in opts["trees"] if os.path.isdir(t) and agent_of(t)]
    scouts = opts["scouts"]
    unread = []
    if opts["trees"] and not trees:
        unread.append("no agent tree could be read")
    if check in ("unfunded", "readers", "monitor", "weekly", "skills", "bixdaily", "bixowner") and not (scouts and os.path.isdir(scouts)):
        unread.append("the bee-scouts checkout could not be read")
    if unread:
        for line in unread:
            print("UNREAD", line)
        return 2
    results_dir = opts["results"] or os.path.join(HERE, "..", "results")

    def results(agent, tool):
        return read_json(os.path.join(results_dir, f"hivepunk-{agent}", f"{tool}.json"))

    problems, notes = [], []
    try:
        if check == "unfunded":
            problems, skipped = check_unfunded(trees, lambda n: read_json(os.path.join(scouts, "health", f"{n}.json")), now)
            notes = skipped
        elif check == "readers":
            text = read(os.path.join(scouts, "READERS.md"))
            if text is None:
                print("UNREAD bee-scouts READERS.md")
                return 2
            problems, unknown = check_readers(text, [(agent_of(t), f) for t in trees for f in tree_files(t)])
            notes = [f"{unknown} UNKNOWN host read kind(s)"]
        elif check == "finished":
            problems = check_finished(trees, results, ship("B-17r"))
        elif check == "sources":
            problems = check_sources({agent_of(t): read(os.path.join(t, "LESSONS.md")) or "" for t in trees}, ship("B-15r"))
        elif check == "monitor":
            found = check_monitor(read(os.path.join(scouts, "MONITOR.md")), now)
            if found is None:
                print("UNREAD bee-scouts MONITOR.md")
                return 2
            problems = found
        elif check == "steps":
            since = ship("B-02r")
            problems = check_steps([(agent_of(t), f, read(os.path.join(t, "work", f))) for t in trees for f in files_under(t, "work")
                                    if f.endswith(".md") and (note_time(f) or since) > since], since)
        elif check == "weekly":
            folder = os.path.join(scouts, "costs", "weekly")
            problems = check_weekly(files_under(scouts, "costs/weekly"), lambda name: read(os.path.join(folder, name)), now)
        elif check == "stale":
            for t in trees:
                n = agent_of(t)
                work = [(f, read(os.path.join(t, "work", f))) for f in files_under(t, "work")
                        if f.endswith(".md") and (note_time(f) or now) > now - datetime.timedelta(days=7)]
                problems += [f"#{n}: {p}" for p in check_stale(read(os.path.join(t, "OPPORTUNITIES.md")), work, now)]
        elif check == "playbook":
            for t in trees:
                problems += check_playbook(agent_of(t), read(os.path.join(t, "PLAYBOOK.md")))
        elif check == "format":
            problems = check_format({agent_of(t): read(os.path.join(t, "LESSONS.md")) or "" for t in trees})
        elif check == "verdicts":
            records = []
            for path in sorted(glob.glob(os.path.join(results_dir, "hivepunk-*", "*.json"))):
                doc = read_json(path)
                if isinstance(doc, dict) and "verdict" in doc:
                    records.append((os.path.relpath(path, results_dir), doc))
            problems = check_verdicts(records)
            titles = {}
            for _, r in records:
                titles[verdict_title(r)] = titles.get(verdict_title(r), 0) + 1
            notes = [f"{len(records)} runner records: " + ", ".join(f"{k} {v}" for k, v in sorted(titles.items()))]
        elif check == "licence":
            for t in trees:
                problems += check_licence(agent_of(t), t)
        elif check == "skills":
            registry = read_json(os.path.join(scouts, "skills", "registry.json"))
            problems = check_skills(registry, {agent_of(t): set(files_under(t, "skills")) for t in trees})
        elif check == "judge":
            folder = opts["tests"] or os.path.join(HERE, "..", "judge-test")
            tests = [(f, read_json(os.path.join(folder, f))) for f in sorted(os.listdir(folder))] if os.path.isdir(folder) else []
            models = set()
            for t in trees:
                judged = sorted(f for f in files_under(t, "work") if f.endswith(".judgement.json"))
                for f in judged[-3:]:
                    models.add((read_json(os.path.join(t, "work", f)) or {}).get("model"))
            problems = check_judge([x for x in tests if x[0].endswith(".json")], models)
        elif check == "bixdaily":
            problems = check_bixdaily(read(os.path.join(scouts, "builder-index", "DAILY.md")), now)
        elif check == "bixowner":
            folder = os.path.join(scouts, "builder-index")
            names = [f for f in files_under(scouts, "builder-index") if f.endswith(".json")]
            problems, unrecorded = check_bixowner([(f, read_json(os.path.join(folder, f))) for f in names])
            notes = [f"{len(names)} builder-index record(s); {len(unrecorded)} reviewed before owners were recorded" + (f": {', '.join(unrecorded[:20])}" if unrecorded else "")]
        elif check == "goal":
            for t in trees:
                text = read(os.path.join(t, "GOAL.md"))
                if text is None:
                    continue
                health = read_json(os.path.join(scouts, "health", f"{agent_of(t)}.json"))
                problems += [f"#{agent_of(t)}: {p}" for p in goal_lint(text) + goal_stuck(text, now, health)]
        else:
            print(__doc__)
            return 2
    except Exception as error:  # a guard with no ship time, or an input that broke the reader: never a pass
        print(f"STOP records {check}: {error.__class__.__name__}: {error}")
        return 2
    for line in problems:
        print("FAIL", line)
    for line in notes:
        print("NOTE", line)
    print(f"records {check}: {len(problems)} finding(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
