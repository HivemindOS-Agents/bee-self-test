#!/usr/bin/env python3
"""LESSONS.md lines written after a guard's ship time (3 Dec 2026 add-on, Part 2; scripts/guard_ship_times.json).

A guard here judges only lines dated after its ship time, so a count it reports can fall: old lines are never edited.
With no ship time the guard refuses to run (exit 2).

--retry, guard 456 (2 Dec 2026 update row 222, HB-163; the add-on's row 222): one retry on an unreadable answer, then a
held play. An unreadable-answer line is a LESSONS.md line whose reason says the model's answer was cut off, unreadable
or not JSON (UNREADABLE below), or that carries the cause code model-output. Among lines dated after the ship time:
  - at most 1 such line per agent, per play, per UTC day;
  - the retry's outcome is in the same line: "· retry: <outcome>" (for example "retry: readable" or
    "retry: unreadable (not JSON), held play");
  - the line names the answer it asked for, "· answer <format>@<output cap>" (json@4096), so a change can be seen;
  - when the retry was unreadable too, the line says "held play" (Q198's term), and the play is held: any later line
    of the same play whose answer format or output cap is not a different one is a third offer, and fails.
A cut-off body then a non-JSON body is therefore one line and a held play.

--hold-words, Q198 (2 Dec 2026 update, the add-on's default): new health and LESSONS.md lines say "held play" (a play
unoffered under rows 214 or 222) or "parked repair", never "hold", "held" or "policy hold" alone. A line dated after the
Q198 ship time that has the word hold or held (whole words: "holds", "holder" and "threshold" are other words) and
neither term fails; a line with either passes. Row 214's own fixed wording counts as a term, because it is a rule that
held, not a play: the label "Skipped (rule held)" and the bucket sentence's "rules that held". The lines read: every
dated list line of each LESSONS.md (every version since the ship time), and each bee-scouts health/log/<day>.jsonl line
from the ship time, without the repair and policy-skip entries it repeats from before then. The host's copy of these
words is core agent-held-words.ts in the hivemind-os repository (made the same as HOLD and TERMS here on 5 Dec 2026, when
the host's lesson stats became "state settled · worked N" and its funds line "Held play:"); keep the two the same.

    python3 scripts/lesson_lines.py --self-test
    python3 scripts/lesson_lines.py --retry AGENT_CLONE...      # clones of hivepunk-<n> (blobless, no checkout is fine)
    python3 scripts/lesson_lines.py --hold-words AGENT_CLONE... # the same clones; health logs read from bee-scouts

Exit 0: nothing wrong. 1: a problem. 2: a LESSONS.md could not be read, or the guard has no ship time.
"""
import datetime
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard_ship  # noqa: E402
import health_lessons  # noqa: E402  (its fetch is the bad-certificate-tested reader of bee-scouts' health log)

LINE = re.compile(r"^- (?P<kind>[A-Z][\w ]*(?: \([^)]*\))?): (?P<play>.+?) · .*?(?P<at>\d{4}-\d\d-\d\d \d\d:\d\d) UTC\b.*$")
UNREADABLE = re.compile(r"\b(?:unreadable|cut[- ]off|cut off|truncated|degenerate|not (?:valid )?JSON|non-JSON)\b|model-output", re.I)
RETRY = re.compile(r"· retry: (?P<outcome>[^·]+?)\s*(?=·|$)")
ANSWER = re.compile(r"· answer (?P<tag>[\w.+-]+@\d+)\b")
RETRY_BAD = re.compile(r"\b(?:unreadable|cut[- ]off|cut off|truncated|degenerate|not (?:valid )?JSON|non-JSON|failed)\b", re.I)


HOLD = re.compile(r"\b(?:hold|held)\b", re.I)
TERMS = re.compile(r"\bheld plays?\b|\bparked repairs?\b|\(rule held\)|\brules? that held\b", re.I)
DATED = re.compile(r"^- .*? · (\d{4}-\d\d-\d\d \d\d:\d\d) UTC\b")


def hold_word_problem(text):
    """Q198: True when a line says hold or held with neither "held play" nor "parked repair" (nor row 214's wording)."""
    return bool(HOLD.search(text)) and not TERMS.search(text)


def dated_lines(text, since):
    """Every list line of a LESSONS.md dated at or after `since` (its failures, rejections, skips and gotchas)."""
    out = []
    for raw in (text or "").splitlines():
        m = DATED.match(raw.strip())
        if m and datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc) >= since:
            out.append(raw.strip())
    return out


def health_line_text(record, since):
    """The words a health log line says anew: every string in it, less the repair and policy-skip entries whose own
    time is before `since` (a health line repeats every open repair, written days earlier)."""
    def when(entry):
        times = [entry.get(k) for k in ("closedAt", "lastObservedAt", "lastTryAt", "at", "firstFailureAt") if isinstance(entry.get(k), str)]
        parsed = []
        for t in times:
            try:
                parsed.append(datetime.datetime.fromisoformat(t.replace("Z", "+00:00")))
            except ValueError:
                pass
        return max(parsed) if parsed else None

    words = []

    def walk(value, key=None):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, k)
        elif isinstance(value, list):
            for v in value:
                if key in ("repairs", "policySkips") and isinstance(v, dict) and (when(v) is None or when(v) < since):
                    continue
                walk(v, key)
        elif isinstance(value, str):
            words.append(value)
    walk(record)
    return " · ".join(words)


def hold_problems(agent, lessons, health_records, since):
    out = []
    for line in dated_lines(lessons, since):
        if hold_word_problem(line):
            out.append(f"#{agent} LESSONS.md: says hold or held without 'held play' or 'parked repair': {line[:160]}")
    for record in health_records:
        at = str(record.get("at") or "")
        try:
            if datetime.datetime.fromisoformat(at.replace("Z", "+00:00")) < since:
                continue
        except ValueError:
            continue
        text = health_line_text(record, since)
        if hold_word_problem(text):
            hit = HOLD.search(text)
            out.append(f"#{agent} health log {at}: says hold or held without 'held play' or 'parked repair': ...{text[max(0, hit.start() - 60):hit.end() + 60]}...")
    return out


def health_log(since, now=None):
    """bee-scouts health/log/<day>.jsonl records from the day of `since` to today, or None when a day could not be read."""
    import json
    now = now or datetime.datetime.now(datetime.timezone.utc)
    day, out = since.date(), []
    while day <= now.date():
        text = health_lessons.fetch(health_lessons.LOG.format(day=day.isoformat()))
        if text is None:
            return None
        for raw in text.splitlines():
            if raw.strip():
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    return None
        day += datetime.timedelta(days=1)
    return out


def run_hold_words(clones, out=sys.stdout):
    try:
        since = guard_ship.ship_time("Q198")
    except guard_ship.NoShipTime as error:
        print(f"STOP {error}", file=out)
        return 2
    records = health_log(since)
    if records is None:
        print("Q198: unread: a bee-scouts health log day could not be read", file=out)
        return 2
    problems, unread = [], []
    agents = [agent_of(c) for c in clones]
    for clone in clones:
        n = agent_of(clone)
        try:
            lessons = lessons_text(clone, since)
        except (OSError, subprocess.SubprocessError) as error:
            unread.append(f"{clone}: LESSONS.md ({error.__class__.__name__})")
            continue
        problems += hold_problems(n, lessons, [r for r in records if str(r.get("agent")) == n], since)
    problems += hold_problems("other", "", [r for r in records if str(r.get("agent")) not in agents], since)
    for p in problems + [f"unread: {u}" for u in unread]:
        print(f"Q198: {p}", file=out)
    print(f"Q198: {len(problems)} line(s) since {since.strftime('%Y-%m-%dT%H:%M:%SZ')} say hold or held alone", file=out)
    return 2 if unread else 1 if problems else 0


def lines_of(text, agent):
    """Each dated list line of a LESSONS.md as {agent, kind, play, at, text}, oldest first."""
    out = []
    for raw in (text or "").splitlines():
        m = LINE.match(raw.strip())
        if not m:
            continue
        at = datetime.datetime.strptime(m.group("at"), "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc)
        out.append({"agent": agent, "kind": m.group("kind"), "play": m.group("play").strip(), "at": at, "text": raw.strip()})
    return sorted(out, key=lambda l: l["at"])


def reason(line):
    m = re.search(r"· Reason: (.*?)(?= · \d{4}-\d\d-\d\d \d\d:\d\d UTC)", line["text"])
    return m.group(1) if m else line["text"]


def unreadable(line):
    return bool(UNREADABLE.search(reason(line))) or "model-output" in line["text"]


def retry_problems(lines, since):
    """Guard 456 over one agent's lines. Returns (problems, held) where held maps play -> the answer tag it was held on."""
    problems, held, per_day = [], {}, {}
    for line in lines:
        if line["at"] < since:
            continue
        play, when = line["play"], line["at"].strftime("%Y-%m-%d %H:%M")
        answer = ANSWER.search(line["text"])
        tag = answer.group("tag") if answer else None
        if play in held and (tag is None or tag == held[play]):
            problems.append(f"#{line['agent']} {when} {play!r}: offered again while it is a held play, before its answer format or output cap changed (held on {held[play] or 'no answer named'})")
        elif play in held:
            del held[play]  # the answer format or the cap changed: the play may be offered again
        if not unreadable(line):
            continue
        day = (play, line["at"].date())
        per_day[day] = per_day.get(day, 0) + 1
        if per_day[day] == 2:
            problems.append(f"#{line['agent']} {when} {play!r}: a second unreadable-answer line on {line['at'].date()}: at most one a play a day, the retry in the same line")
        retry = RETRY.search(line["text"])
        if not retry:
            problems.append(f"#{line['agent']} {when} {play!r}: an unreadable-answer line with no '· retry: <outcome>' in it")
            continue
        if tag is None:
            problems.append(f"#{line['agent']} {when} {play!r}: an unreadable-answer line that names no '· answer <format>@<cap>'")
        if RETRY_BAD.search(retry.group("outcome")):
            if "held play" not in line["text"]:
                problems.append(f"#{line['agent']} {when} {play!r}: the retry was unreadable too, and the line does not say 'held play'")
            held[play] = tag
    return problems, held


def git(clone, *args):
    return subprocess.run(["git", "-C", clone, *args], capture_output=True, text=True, timeout=120, check=True).stdout


def lessons_text(clone, since=None):
    """LESSONS.md as it stands, and with `since` every line any version of it held from a day before then: the host
    keeps a rolling list, so a line can leave the file before a scheduled run reads it."""
    texts = [git(clone, "show", "HEAD:LESSONS.md")]
    if since is not None:
        after = (since - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for sha in git(clone, "log", f"--since={after}", "--format=%H", "--", "LESSONS.md").split():
            try:
                texts.append(git(clone, "show", f"{sha}:LESSONS.md"))
            except subprocess.SubprocessError:
                continue  # the commit deleted it
    seen, out = set(), []
    for text in texts:
        for raw in text.splitlines():
            if raw.strip() and raw.strip() not in seen:
                seen.add(raw.strip())
                out.append(raw.strip())
    return "\n".join(out)


def agent_of(clone):
    return os.path.basename(os.path.normpath(clone)).replace("hivepunk-", "")


def run_retry(clones, out=sys.stdout):
    try:
        since = guard_ship.ship_time("456")
    except guard_ship.NoShipTime as error:
        print(f"STOP {error}", file=out)
        return 2
    problems, unread, counted = [], [], 0
    for clone in clones:
        try:
            lines = lines_of(lessons_text(clone, since), agent_of(clone))
        except (OSError, subprocess.SubprocessError) as error:
            unread.append(f"{clone}: LESSONS.md ({error.__class__.__name__})")
            continue
        counted += sum(1 for l in lines if l["at"] >= since and unreadable(l))
        got, held = retry_problems(lines, since)
        problems += got
        for play, tag in held.items():
            print(f"guard 456: #{agent_of(clone)} {play!r} is a held play on {tag or 'no answer named'}", file=out)
    for p in problems + [f"unread: {u}" for u in unread]:
        print(f"guard 456: {p}", file=out)
    print(f"guard 456: {counted} unreadable-answer line(s) since {since.strftime('%Y-%m-%dT%H:%M:%SZ')}, {len(problems)} problem(s)", file=out)
    return 2 if unread else 1 if problems else 0


# ------------------------------------------------------------------------------------------------------------ fixtures
def self_test():
    bad, cases = [], 0

    def want(label, ok, got=None):
        nonlocal cases
        cases += 1
        if not ok:
            bad.append(f"{label}: got {got}")

    since = datetime.datetime(2026, 12, 5, 0, 0, tzinfo=datetime.timezone.utc)
    tail = " · source: its log at 2026-12-05T10:00Z · sha a3a59d12 · lesson L3cf840bb · causeHash cebfe1be7 · Went to: host_cause"

    def line(at, why, extra="", play="Propose a fix or an improvement"):
        return f"- Failed: {play} · Reason: {why} · 2026-12-05 {at} UTC{extra}{tail}"

    # The failing fixtures first.
    two = "\n".join([line("10:00", "The model's answer was cut off.", " · retry: readable · answer json@4096"),
                     line("14:00", "The model's answer was not JSON.", " · retry: readable · answer json@4096")])
    got, _ = retry_problems(lines_of(two, "547"), since)
    want("two unreadable-answer lines of one play in a day fail", len(got) == 1 and "second unreadable-answer line" in got[0], got)
    got, _ = retry_problems(lines_of(line("10:00", "The model's answer was cut off. It tries again at the next check-in.", " · answer json@4096"), "547"), since)
    want("an unreadable-answer line with no retry outcome fails", len(got) == 1 and "no '· retry" in got[0], got)
    got, _ = retry_problems(lines_of(line("10:00", "The model's answer was cut off.", " · retry: unreadable (not JSON) · answer json@4096"), "547"), since)
    want("a retry unreadable too that does not say held play fails", len(got) == 1 and "held play" in got[0], got)
    held_line = line("10:00", "The model's answer was cut off.", " · retry: unreadable (not JSON), held play · answer json@4096")
    third = "\n".join([held_line, line("16:00", "No proposal this time: the thinking call failed.", " · answer json@4096")])
    got, _ = retry_problems(lines_of(third, "547"), since)
    want("a third offer of the held play before the answer changed fails", len(got) == 1 and "offered again" in got[0], got)
    got, _ = retry_problems(lines_of("\n".join([held_line, line("16:00", "No proposal this time: the thinking call failed.")]), "547"), since)
    want("a third offer that names no answer cannot show a change: fails", len(got) == 1 and "offered again" in got[0], got)
    got, _ = retry_problems(lines_of(line("10:00", "The model's answer was cut off.", " · retry: readable"), "547"), since)
    want("an unreadable-answer line that names no answer fails", len(got) == 1 and "names no" in got[0], got)

    # Then what passes.
    got, held = retry_problems(lines_of(held_line, "547"), since)
    want("a cut-off body then a non-JSON body: one line and a held play", got == [] and held == {"Propose a fix or an improvement": "json@4096"}, (got, held))
    changed = "\n".join([held_line, line("16:00", "No proposal this time: the thinking call failed.", " · answer json@8192")])
    got, held = retry_problems(lines_of(changed, "547"), since)
    want("offered again once the output cap changed: passes, and no longer held", got == [] and held == {}, (got, held))
    other_play = "\n".join([held_line, line("12:00", "The model's answer was cut off.", " · retry: readable · answer md@2048", play="Research a topic")])
    want("another play's line is its own", retry_problems(lines_of(other_play, "547"), since)[0] == [])
    next_day = "\n".join([line("10:00", "The model's answer was cut off.", " · retry: readable · answer json@4096"),
                          line("10:00", "The model's answer was cut off.", " · retry: readable · answer json@4096").replace("2026-12-05 10:00", "2026-12-06 10:00")])
    want("one a day: the next day's line is its own", retry_problems(lines_of(next_day, "547"), since)[0] == [])
    old = line("10:00", "The model's answer was cut off.").replace("2026-12-05", "2026-12-03")
    want("a line before the ship time is history, never judged", retry_problems(lines_of(old + "\n" + old, "547"), since)[0] == [])
    # A real line of 3 Dec (632's LESSONS.md): a thinking call that failed is not an unreadable answer.
    real = ("- Failed: Propose a fix or an improvement · Reason: No proposal this time: the thinking call failed. It tries again at the next "
            "check-in. · 2026-12-05 05:42 UTC · source: its log at 2026-12-03T05:42Z · sha a3a59d12 · lesson L3cf840bb · causeHash cebfe1be7 · "
            "state active · applied 1 · held 1 · recurred 0 · Went to: repair")
    want("632's 'the thinking call failed' is not an unreadable answer", not unreadable(lines_of(real, "632")[0]))
    want("the play is read from the line", lines_of(real, "632")[0]["play"] == "Propose a fix or an improvement")
    want("row 214's label is a line kind", lines_of("- Skipped (rule held): Pay an outside service · Reason: x · 2026-12-05 04:43 UTC · Went to: policy_skip", "1071")[0]["kind"] == "Skipped (rule held)")

    # Q198: the failing fixture first.
    on_hold = "- Failed: Research a topic · Reason: The play is on hold until the output cap changes. · 2026-12-05 10:00 UTC · Went to: host_cause"
    got = hold_problems("547", on_hold, [], since)
    want("Q198: a line that says 'on hold' alone fails", len(got) == 1, got)
    want("Q198: 'policy hold' alone fails", hold_word_problem("Skipped: pay-outside · policy hold until the list changes"))
    want("Q198: today's lesson stats 'state held · held 4' fail", hold_word_problem(real))
    want("Q198: a line with 'held play' passes", hold_problems("547", on_hold.replace("The play is on hold", "It is a held play"), [], since) == [])
    want("Q198: a line with both 'hold' and 'parked repair' passes", not hold_word_problem("A parked repair: on hold until the ask changes"))
    want("Q198: row 214's label and bucket sentence are terms", not hold_word_problem("- Skipped (rule held): Pay an outside service") and not hold_word_problem("`policy_skip` and `stopped_on_rule` are rules that held"))
    want("Q198: holds, holder and threshold are other words", not hold_word_problem("stdout holds only rows; its holder; a threshold"))
    want("Q198: the host's lesson stats from 5 Dec pass", not hold_word_problem("lesson L3cf840bb · causeHash cebfe1be7 · state settled · applied 5 · worked 4 · recurred 1"))
    want("Q198: the host's funds line from 5 Dec passes", not hold_word_problem("- Held play: Propose · Reason: not dispatched, no funds for its paid call"))
    want("Q198: a goal recheck that held up passes", not hold_word_problem("- Still true: Ship index v2 · done 2026-12-01 · it still answers · rechecked 2026-12-08"))
    want("Q198: a line before the ship time is history", hold_problems("547", on_hold.replace("2026-12-05", "2026-12-03"), [], since) == [])
    old_repair = {"id": "rp-1-t-x", "cause": "held until the base check", "lastObservedAt": "2026-12-01T00:00:00Z"}
    new_repair = {**old_repair, "lastObservedAt": "2026-12-05T09:00:00Z"}
    want("Q198: a health line written after the ship time that says held alone fails", len(hold_problems("1", "", [{"agent": "1", "at": "2026-12-05T10:00:00Z", "status": "ok", "repairs": [new_repair]}], since)) == 1)
    want("Q198: a repair it repeats from before the ship time is not its words", hold_problems("1", "", [{"agent": "1", "at": "2026-12-05T10:00:00Z", "status": "ok", "repairs": [old_repair]}], since) == [])

    for b in bad:
        print("FAIL", b)
    print(f"lesson lines self-test: {cases - len(bad)} of {cases} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] == ["--retry"] and len(argv) > 1:
        return run_retry(argv[1:])
    if argv[:1] == ["--hold-words"] and len(argv) > 1:
        return run_hold_words(argv[1:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
