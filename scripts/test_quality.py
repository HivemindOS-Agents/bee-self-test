#!/usr/bin/env python3
"""Test-quality guardrails for a second read (2 Dec 2026 update, row 209, HB-150; guard 443).

A re-run of a project's own tests counts towards "checked" only when the suite is worth reproducing: at least 5 tests,
none skipped, not all trivial, the same counts on all 3 runs, and no failure that comes from a missing key or the network
(the tests run with the network off). Anything else stays "Ran" with its reason, and a run whose 3 results differ reads
"Ran, mixed". Nothing here is a verdict on the project.

  test_quality.py --self-test   the four fixtures of guard 443 (empty suite, always-pass/trivial, flaky, needs a key or
                                the network) and the clean case

Reads text and counts only; runs nothing. scripts/second_read.py and scripts/cross_rerun_intake.py import it."""
import re, sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
MIN_TESTS = 5
# A failure the sandbox causes, not the project: the network is off while tests run, and no key is ever given.
NEEDS = re.compile(r"ENOTFOUND|EAI_AGAIN|getaddrinfo|ECONNREFUSED|ECONNRESET|ENETUNREACH|network is unreachable|Temporary failure in name resolution|"
                   r"fetch failed|Could not resolve host|Name or service not known|"
                   r"\b[A-Z][A-Z0-9_]*(?:API_KEY|_TOKEN|PRIVATE_KEY|_SECRET)\b[^\n]{0,40}(?:not set|missing|required|undefined)|"
                   r"(?:missing|no) (?:API key|api key|private key|environment variable)", re.I)
# A test that asserts nothing: runners that report it say so in words.
TRIVIAL = re.compile(r"\b0 assertions\b|\bassertions:\s*0\b|No assertions were (?:made|called)|expect\.assertions\(0\)|"
                     r"test (?:has|had) no assertions|Test functions? (?:has|have) no expect", re.I)


def skipped(text):
    """Skipped (or todo) tests in a run's output, summed over every summary line; 0 when none is named."""
    t = ANSI.sub("", text or "")
    n = 0
    for pat in (r"^Tests:\s+.*?(\d+) skipped", r"^Tests:\s+.*?(\d+) todo", r"^\s*Tests\s+.*?(\d+) skipped", r"^\s*Tests\s+.*?(\d+) todo",
                r"^[#ℹ] skipped (\d+)", r"^[#ℹ] todo (\d+)", r"(\d+) skipped(?:,| in| =|$)", r"\(skipped=(\d+)\)", r"^--- SKIP:"):
        for m in re.finditer(pat, t, re.M):
            n += int(m.group(1)) if m.groups() else 1
        if n:
            break
    return n


def classify(runs, logs=()):
    """`runs`: the 3 runs' counts ({passed, failed, total} or {} when a run gave no summary); `logs`: their output.
    Returns {"state": "eligible" | "Ran" | "Ran, mixed", "reason": str}. "eligible" means the suite may count towards
    checked once it also matches the Lab's own run; it is never "checked" by itself."""
    text = "\n".join(logs)
    if len(runs) != 3:
        return {"state": "Ran", "reason": f"{len(runs)} runs, not 3"}
    if any(not isinstance(r.get("total"), int) or r.get("total", 0) <= 0 for r in runs):
        return {"state": "Ran", "reason": "a run gave no test summary"}
    key = [(r["passed"], r["failed"], r["total"]) for r in runs]
    if len(set(key)) > 1:
        return {"state": "Ran, mixed", "reason": "flaky: the 3 runs differ (" + "; ".join(f"{p} of {t}" for p, _, t in key) + ")"}
    passed, failed, total = key[0]
    if total < MIN_TESTS:
        return {"state": "Ran", "reason": f"fewer than {MIN_TESTS} tests ({total})"}
    skip = max(skipped(l) for l in logs) if logs else 0
    if skip:
        return {"state": "Ran", "reason": f"{skip} tests skipped"}
    if failed and NEEDS.search(ANSI.sub("", text)):
        return {"state": "Ran", "reason": "needs a key or the network, which the sandbox never gives"}
    if TRIVIAL.search(ANSI.sub("", text)):
        return {"state": "Ran", "reason": "trivial: the runner reports tests with no assertions"}
    return {"state": "eligible", "reason": f"{passed} of {total} on each of 3 runs"}


def self_test():
    bad, seen = [], [0]

    def ok(cond, what):
        seen[0] += 1
        if not cond:
            bad.append(what)
    good = {"passed": 12, "failed": 0, "total": 12}
    jest = "Tests:       12 passed, 12 total\n"
    ok(classify([good] * 3, [jest] * 3)["state"] == "eligible", "the clean case is eligible")
    # Guard 443's four fixtures.
    tiny = {"passed": 3, "failed": 0, "total": 3}
    ok(classify([tiny] * 3, ["Tests: 3 passed, 3 total"] * 3) == {"state": "Ran", "reason": "fewer than 5 tests (3)"}, "an empty or tiny suite stays Ran")
    ok(classify([{}, {}, {}], ["no tests found"] * 3)["reason"] == "a run gave no test summary", "a suite with no summary stays Ran")
    trivial = "PASS src/a.test.ts\n  ✓ works (1 ms)\nNo assertions were made in this test\nTests:       12 passed, 12 total\n"
    ok(classify([good] * 3, [trivial] * 3)["reason"].startswith("trivial"), "an always-pass suite with no assertions stays Ran")
    ok(classify([good, good, {"passed": 11, "failed": 1, "total": 12}], [jest] * 3)["state"] == "Ran, mixed", "a flaky suite reads Ran, mixed")
    net = {"passed": 10, "failed": 2, "total": 12}
    netlog = "Error: getaddrinfo ENOTFOUND api.example.com\nTests:       2 failed, 10 passed, 12 total\n"
    ok(classify([net] * 3, [netlog] * 3)["reason"].startswith("needs a key or the network"), "a network-bound failure stays Ran")
    keylog = "Error: OPENAI_API_KEY is not set\nTests:       2 failed, 10 passed, 12 total\n"
    ok(classify([net] * 3, [keylog] * 3)["reason"].startswith("needs a key"), "a key-bound failure stays Ran")
    ok(classify([good] * 3, ["Tests:       1 skipped, 12 passed, 13 total\n"] * 3)["reason"] == "1 tests skipped", "a skipped test stays Ran")
    ok(skipped("ℹ tests 9\nℹ skipped 2\nℹ todo 0\n") == 2 and skipped("===== 5 passed, 1 skipped in 0.2s =====") == 1 and skipped(jest) == 0, "skipped counts per runner")
    ok(classify([good] * 2, [jest] * 2)["reason"] == "2 runs, not 3", "fewer than 3 runs stays Ran")
    for b in bad:
        print("FAIL", b)
    print(f"test_quality self-test: {seen[0] - len(bad)} of {seen[0]}")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--self-test"]:
        sys.exit(self_test())
    print(__doc__, file=sys.stderr)
    sys.exit(2)
