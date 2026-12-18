#!/usr/bin/env python3
"""Feed freshness by content, never by build stamp (25 Nov 2026 dev update, row 102, guard 263; it replaces 24 Nov
§26's rule, guard 26, which read `generatedAt`).

A feed is current only while its newest CONTENT timestamp is at most 48 hours old: the top-level `updatedAt`, or the
newest `updatedAt` or `startedAt` of any item in any top-level list. `generatedAt` and other build stamps are never
read as freshness: pwn.watch was rebuilt on 25 Nov (generatedAt 2026-11-25) while its updatedAt and newest of 960
incidents were still 2026-11-10T01:13:32Z, about 15 days old. A feed with no content timestamp at all is
`no_content_time`, a coverage limit, never current.

When a feed that was stale reads current again (it caught up), it is diffed against the 30-day backfill window: every
backfill entry dated in the last 30 days that no item of the feed matches (a shared CVE or GHSA id, the same address,
or every word of four or more letters of its title) is a gap, to be queued. A caught-up feed with no backfill to diff
against is itself a problem. The live gate is enforced.

    python3 scripts/feed_freshness.py --live --state FILE [--backfill FILE]

Live uses NVD CVE 2.0 publications and supplementary SecurityWeek breach reports. AI is a separate subset by
description or headline. On migration and recovery, match the last 30 days of CISA KEV by exact CVE ID, including
independent NVD archive reads for older records. Optional signed lists add requirements keyed by channel or legacy URL.

    python3 scripts/feed_freshness.py URL_OR_FILE... [--now ISO] [--state FILE] [--backfill FILE] [--name NAME]
    python3 scripts/feed_freshness.py --self-test

--state keeps each lapse open until a successful comparison (a JSON object keyed by URL or file name, or --name); --backfill is
a JSON list of {title, date, source, ids?, url?} for one source. For multiple sources, host checks use the signed
scripts/feed_backfill.json when available, a JSON object keyed by feed URL or channel with one such list per feed.
A recovery without any eligible comparison entries remains open. A feed that is supplied but empty or does not parse stops with
empty_security_setting or unparseable_security_setting (exit 2, scripts/security_input.py). Exit 0 when every feed
is current and nothing caught up undiffed or with gaps, 1 otherwise.
"""
import datetime
import email.utils
import gzip
import http.client
import json
import os
import re
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fail_closed import retry_public_read  # noqa: E402
import security_input as si  # noqa: E402

MAX_AGE_HOURS = 48
BACKFILL_DAYS = 30
CONTENT_KEYS = ("updatedAt", "startedAt")
UA = "bee-self-test-feed-freshness (read-only; https://hivemindos.app)"


def parse_time(value):
    """An ISO 8601 time or date as an aware UTC datetime, or None."""
    if not isinstance(value, str):
        return None
    m = re.match(r"^(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?)(\.\d+)?(Z|[+-]\d\d:?\d\d)?)?$", value.strip())
    if not m:
        return None
    clock = m.group(2) or "00:00:00"
    if len(clock) == 5:
        clock += ":00"
    zone = m.group(4) or "Z"
    zone = "+00:00" if zone == "Z" else (zone if ":" in zone else zone[:3] + ":" + zone[3:])
    try:
        return datetime.datetime.fromisoformat(f"{m.group(1)}T{clock}{zone}").astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def iso(at):
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def content_times(feed):
    """Every content timestamp in the feed: its top-level updatedAt and each list item's updatedAt and startedAt."""
    out = []
    if isinstance(feed, dict):
        top = parse_time(feed.get("updatedAt"))
        if top:
            out.append(top)
        for value in feed.values():
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        out += [t for t in (parse_time(item.get(k)) for k in CONTENT_KEYS) if t]
    return out


def freshness(feed, now, max_age_hours=MAX_AGE_HOURS):
    """{state: current | stale | no_content_time, newest, ageHours, generatedAt}. generatedAt is said, never used."""
    now = parse_time(now) if isinstance(now, str) else now
    times = [at for at in content_times(feed) if at <= now]
    generated = feed.get("generatedAt") if isinstance(feed, dict) else None
    if not times:
        return {"state": "no_content_time", "newest": None, "ageHours": None, "generatedAt": generated}
    newest = max(times)
    age = (now - newest).total_seconds() / 3600
    return {"state": "current" if age <= max_age_hours else "stale", "newest": iso(newest), "ageHours": round(age, 1), "generatedAt": generated}


def is_current(feed, now):
    return freshness(feed, now)["state"] == "current"


def _words(text):
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(w) >= 4}


def matches(entry, item):
    ids = {str(i).upper() for i in entry.get("ids") or []}
    text = json.dumps(item, ensure_ascii=False)
    if ids and any(i in text.upper() for i in ids):
        return True
    if entry.get("url") and entry["url"] in (item.get("url"), item.get("sourceUrl"), item.get("external_url")):
        return True
    words = _words(entry.get("title"))
    have = _words(" ".join(str(item.get(k) or "") for k in ("title", "slug", "product", "summary")))
    return bool(words) and words <= have


def items_of(feed):
    return [i for v in (feed.values() if isinstance(feed, dict) else []) if isinstance(v, list) for i in v if isinstance(i, dict)]


def catch_up(previous, feed, backfill, now, window_days=BACKFILL_DAYS, *, archive=()):
    """previous: the feed's last state ({state}) or None. {caughtUp, diffed, gaps, problems}."""
    now_at = parse_time(now) if isinstance(now, str) else now
    caught = bool(previous) and previous.get("state") in ("stale", "no_content_time") and freshness(feed, now_at)["state"] == "current"
    out = {"caughtUp": caught, "diffed": False, "gaps": [], "problems": []}
    if not caught:
        return out
    if backfill is None:
        out["problems"].append(f"caught up, not diffed against the {window_days}-day backfill: no backfill was given")
        return out
    since = now_at - datetime.timedelta(days=window_days)
    recent = []
    for n, entry in enumerate(backfill, 1):
        at = parse_time(entry.get("date")) if isinstance(entry, dict) else None
        if (at is None or at > now_at or not isinstance(entry.get("title"), str) or not entry["title"].strip()
                or not isinstance(entry.get("ids", []), list)
                or not all(isinstance(i, str) and i.strip() for i in entry.get("ids", []))):
            out["problems"].append(f"caught up, invalid backfill entry {n}")
            return out
        if at >= since:
            recent.append(entry)
    if not recent:
        out["problems"].append(f"caught up, no entries to compare in the {window_days}-day backfill")
        return out
    # Archived records prove coverage but cannot make the current publication stream look fresh.
    items = items_of(feed) + list(archive)
    verified = {ident for item in items if isinstance(item.get("cveIds"), list)
                for ident in item["cveIds"] if isinstance(ident, str)}
    for entry in recent:
        # An identifier mentioned in another description or sharing a prefix is not this CVE.
        covered = (set(entry["ids"]) <= verified if entry.get("source") == "CISA KEV" and entry.get("ids")
                   else any(matches(entry, item) for item in items))
        if not covered:
            out["gaps"].append(entry)
    out["diffed"] = True
    if out["gaps"]:
        out["problems"].append(f"caught up with {len(out['gaps'])} gap(s) in the {window_days}-day backfill: queue them")
    return out


# Stable channel names. Switching sources, or losing the cache, must not skip recovery.
LEGACY = {"incidents": "https://pwn.watch/incidents.json", "incidents-ai": "https://pwn.watch/t/ai.json"}
RECENT = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
LOOKUP = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds="
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BREACHES = "https://www.securityweek.com/category/data-breaches/feed/"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
AI = re.compile(r"\b(?:AI|artificial intelligence|machine learning|deep learning|neural networks?|LLMs?|"
                r"large language models?|model context protocol|MCP|prompt injection|generative models?|"
                r"LangChain|LangFlow|Ollama|LiteLLM|OpenAI|ChatGPT|Claude|Gemini|OpenClaw|PyTorch|TensorFlow|MONAI)\b", re.I)


def read_feed(source):
    if not re.match(r"^https?://", source):
        return si.read_json(source, want=dict)
    limit = 96 * 1024 * 1024 if source == RECENT else 12 * 1024 * 1024

    def download():
        with urllib.request.urlopen(urllib.request.Request(source, headers={"User-Agent": UA}), timeout=30) as r:
            stream = gzip.GzipFile(fileobj=r) if source == RECENT else r
            return stream.read(limit + 1)

    try:
        raw = retry_public_read(download)
    except (OSError, EOFError, zlib.error, http.client.HTTPException) as error:
        raise si.Stop(si.EMPTY, source, f"could not be read: {error}") from error
    if len(raw) > limit:
        raise si.Stop(si.UNPARSEABLE, source, "response too large")
    if source == BREACHES:
        return breach_reports(raw)
    return si.parse_json(source, raw.decode("utf-8", "replace"), want=dict)


def breach_reports(raw):
    """The supplementary breach channel includes incidents that have no CVE."""
    try:
        root = ET.fromstring(raw)
        items = []
        for item in root.findall("./channel/item"):
            title = (item.findtext("title") or "").strip()
            at = email.utils.parsedate_to_datetime(item.findtext("pubDate") or "")
            if title and at.tzinfo:
                items.append({"title": title, "startedAt": iso(at.astimezone(datetime.timezone.utc))})
        if items:
            return items
    except (ValueError, TypeError, OverflowError, ET.ParseError) as error:
        raise si.Stop(si.UNPARSEABLE, BREACHES, "invalid breach report") from error
    raise si.Stop(si.EMPTY, BREACHES, "no dated breach reports")


def catalog(source, count):
    data = read_feed(source)
    rows = data.get("vulnerabilities")
    if not isinstance(rows, list) or type(data.get(count)) is not int or len(rows) != data[count] or data.get("startIndex", 0) != 0:
        raise si.Stop(si.UNPARSEABLE, source, "incomplete vulnerability list")
    if not rows and not source.startswith(LOOKUP):
        raise si.Stop(si.EMPTY, source, "no records")
    for row in rows:
        if not isinstance(row, dict):
            raise si.Stop(si.UNPARSEABLE, source, "invalid record")
    return rows


def nvd_records(source, now):
    records = {}
    for row in catalog(source, "totalResults"):
        cve = row.get("cve")
        if not isinstance(cve, dict):
            raise si.Stop(si.UNPARSEABLE, source, "missing CVE record")
        if cve.get("vulnStatus") == "Rejected":
            continue
        ident, at = cve.get("id"), parse_time(cve.get("published"))
        descriptions = cve.get("descriptions")
        if not isinstance(descriptions, list):
            raise si.Stop(si.UNPARSEABLE, source, "missing CVE descriptions")
        text = next((d["value"] for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"
                     and isinstance(d.get("value"), str) and d["value"].strip()), "")
        if not text or not isinstance(ident, str) or not CVE.fullmatch(ident) or not at or at > now:
            raise si.Stop(si.UNPARSEABLE, source, "invalid CVE identity, description or publication time")
        if ident in records:
            raise si.Stop(si.UNPARSEABLE, source, "duplicate CVE record")
        records[ident] = {"cveIds": [ident], "summary": text, "startedAt": iso(at)}
    return records


def kev_entries(now):
    entries = []
    for row in catalog(KEV, "count"):
        ident, at, title = row.get("cveID"), parse_time(row.get("dateAdded")), row.get("vulnerabilityName")
        if not isinstance(ident, str) or not CVE.fullmatch(ident) or not at or at > now or not isinstance(title, str) or not title.strip():
            raise si.Stop(si.UNPARSEABLE, KEV, "invalid KEV identity, date or title")
        if at >= now - datetime.timedelta(days=BACKFILL_DAYS):
            entries.append({"ids": [ident], "title": title, "date": iso(at), "source": "CISA KEV"})
    return entries


def channels(items):
    return {"incidents": items, "incidents-ai": [item for item in items if AI.search(item.get("summary") or item["title"])]}


def live_inputs(now, state, extra):
    """Use publication time only. A KEV listing is a requirement, never proof of its own coverage."""
    records = nvd_records(RECENT, now)
    if not records:
        raise si.Stop(si.EMPTY, RECENT, "no published records")
    try:
        news = read_feed(BREACHES)
    except si.Stop as stop:
        print("Supplemental breach reporting unavailable:", stop.line(), file=sys.stderr)
        news = []
    current = channels(list(records.values()) + news)
    print(f"NVD recent publications: {len(records)}, SecurityWeek breach reports: {len(news)}, AI matches: {len(current['incidents-ai'])}")
    for name, previous in LEGACY.items():
        # A first run, lost cache or unresolved legacy lapse all require independent verification.
        if state.get(previous, {}).get("state") in ("stale", "no_content_time") or state.get(name, {}).get("state") != "current":
            state[name] = {"state": "stale"}
    feeds = {name: {"incidents": items} for name, items in current.items()}
    if all(state[name].get("state") == "current" for name in feeds):
        return feeds, {}, {}
    requirements = channels(kev_entries(now))
    missing = sorted({e["ids"][0] for e in requirements["incidents"]} - records.keys())
    archive = {}
    for start in range(0, len(missing), 100):
        if start:
            time.sleep(6)
        batch = missing[start:start + 100]
        found = nvd_records(LOOKUP + ",".join(batch), now)
        if found.keys() - set(batch):
            raise si.Stop(si.UNPARSEABLE, LOOKUP, "unexpected record in archive lookup")
        archive.update(found)
    print(f"CISA KEV last {BACKFILL_DAYS} days: {len(requirements['incidents'])}, AI: {len(requirements['incidents-ai'])}, "
          f"independently retrieved from NVD archive: {len(archive)} of {len(missing)}")
    for name, previous in LEGACY.items():
        requirements[name] += extra.get(name, []) + extra.get(previous, [])
    return feeds, requirements, channels(list(archive.values()))


def main(argv):
    if argv[:1] == ["--self-test"]:
        import unittest
        suite = unittest.defaultTestLoader.discover(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"), pattern="test_feed_freshness.py")
        return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1
    opts, sources, i = {}, [], 0
    while i < len(argv):
        if argv[i] in ("--now", "--state", "--backfill", "--name"):
            if i + 1 >= len(argv):
                print(si.Stop(si.EMPTY, argv[i], "supplied but empty").line(), file=sys.stderr)
                return si.EXIT_STOP
            opts[argv[i]] = argv[i + 1]
            i += 2
        else:
            sources.append(argv[i])
            i += 1
    live = sources == ["--live"]
    if live:
        sources = list(LEGACY)
    if not sources:
        print(__doc__)
        return si.EXIT_STOP
    now = parse_time(opts.get("--now")) if opts.get("--now") else datetime.datetime.now(datetime.timezone.utc)
    try:
        state = si.read_json(opts["--state"], default={}, why="no earlier run") if opts.get("--state") else {}
        if not now or not all(isinstance(value, dict) for value in state.values()):
            raise si.Stop(si.UNPARSEABLE, "feed freshness", "invalid clock or state")
        backfill = si.read_json(opts["--backfill"], want=dict if len(sources) > 1 else list) if "--backfill" in opts else None
        if isinstance(backfill, dict) and not all(isinstance(entries, list) for entries in backfill.values()):
            raise si.Stop(si.UNPARSEABLE, opts["--backfill"], "expected a list per feed")
    except si.Stop as stop:
        print(stop.line(), file=sys.stderr)
        return si.EXIT_STOP
    bad = stopped = 0
    archive = {}
    if live:
        try:
            feeds, backfill, archive = live_inputs(now, state, backfill or {})
        except si.Stop as stop:
            print(stop.line(), file=sys.stderr)
            # On a failed read, require a fresh comparison even if the last successful run was current.
            for name in sources:
                state[name] = {"state": "no_content_time", "at": iso(now)}
            stopped = 1
            sources = []
    for source in sources:
        name = opts.get("--name") if len(sources) == 1 and opts.get("--name") else os.path.basename(source) if not source.startswith("http") else source
        try:
            feed = feeds[source] if live else read_feed(source)
        except si.Stop as stop:
            print(stop.line(), file=sys.stderr)
            stopped += 1
            continue
        got = freshness(feed, now)
        entries = backfill.get(name) if isinstance(backfill, dict) else backfill
        up = catch_up(state.get(name), feed, entries, now, archive=archive.get(name, ()))
        print(f"{name}: {got['state']} (newest content {got['newest'] or 'none'}, {got['ageHours']} h old; generatedAt {got['generatedAt'] or 'none'}, not read)")
        if up["caughtUp"]:
            print(f"{name}: caught up since the last run" + (f"; {len(up['gaps'])} gap(s) in the backfill window" if up["diffed"] else ""))
            for gap in up["gaps"]:
                print(f"  gap: {gap.get('date')} {gap.get('title')} ({gap.get('source', '?')})")
        for problem in up["problems"]:
            print(f"{name}: {problem}")
        bad += got["state"] != "current" or bool(up["problems"])
        # Preserve the last lapse if recovery is unverified. Otherwise the next run sees a current
        # predecessor, skips the required comparison and passes with exactly the same missing evidence.
        if not up["problems"]:
            state[name] = {"state": got["state"], "newest": got["newest"], "at": iso(now)}
            if live and got["state"] == "current":
                state.pop(LEGACY[name], None)
    if opts.get("--state"):
        with open(opts["--state"], "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=1, sort_keys=True)
    if stopped:
        return si.EXIT_STOP
    print("feed freshness:", "PASS" if not bad else f"FAIL ({bad} feed(s) stale, without a content time, or caught up undiffed or with gaps)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
