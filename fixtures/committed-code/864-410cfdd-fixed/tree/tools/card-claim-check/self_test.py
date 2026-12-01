#!/usr/bin/env python3
"""Self-test for check_cards.py. No sockets, no DNS, no network at all.

Method: there is no real socket, no HTTP server and no resolver lookup in
this file. check_cards.urlopen and check_cards.preflight_host are
monkeypatched with a fake in-process opener that returns canned responses
(200, 404, 500, 403, 204, redirects, a redirect loop, a timeout and a
connection-refused error) for URLs on a fake-invalid host that is never
contacted.

IP-literal test strings are BUILT from parts (ip(...) below) rather than
written as literals. An earlier version of this file had its IP literals
replaced by the text '[redacted]' in storage, which made the host checks
compare the wrong strings and fail. Building them avoids that.

Prints the tool's logged output, then each check; exits 0 only if all pass.
"""
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_cards as cc  # noqa: E402

BASE = "http://fake.invalid"  # never contacted: the fake opener intercepts


def ip(*parts):
    """Build a dotted string from parts, e.g. ip('127','0','0','1')."""
    return ".".join(str(p) for p in parts)


class FakeResp:
    """Minimal in-process stand-in for an HTTP response object."""
    def __init__(self, code, body=b"", final_url=""):
        self._code = code
        self._body = body
        self._final = final_url
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def getcode(self):
        return self._code
    def geturl(self):
        return self._final
    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]


def _http_error(url, code, reason):
    return urllib.error.HTTPError(url, code, reason, hdrs=None, fp=None)


def fake_urlopen(req, timeout=None):
    """Canned routing by path; raises exactly what real urlopen would raise."""
    url = req.full_url if hasattr(req, "full_url") else str(req)
    path = urllib.parse.urlsplit(url).path
    if path == "/ok":
        return FakeResp(200, b"<html>artifact</html>", url)
    if path == "/pipe":
        return FakeResp(200, b"fine", url)
    if path == "/missing":
        raise _http_error(url, 404, "Not Found")
    if path == "/boom":
        raise _http_error(url, 500, "Internal Server Error")
    if path == "/forbidden":
        raise _http_error(url, 403, "Forbidden")
    if path == "/login":
        return FakeResp(200, b"<form><input type='password' name='p'></form>", url)
    if path == "/gate":  # redirected to a login page: final URL gives it away
        return FakeResp(200, b"<html>welcome</html>", BASE + "/signin")
    if path == "/hop":  # redirected to a good page
        return FakeResp(200, b"<html>artifact</html>", BASE + "/ok")
    if path == "/loop":
        raise _http_error(url, 302, "Found")
    if path == "/empty":
        return FakeResp(204, b"", url)
    if path == "/slow":
        raise TimeoutError("timed out")
    # Anything else (including the refused-connection case) never connects.
    raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))


def main():
    # Monkeypatch the tool's fetch seam and neutralize any preflight.
    cc.urlopen = fake_urlopen
    cc.preflight_host = lambda parts: ""
    dead = BASE + "/x"  # routed to connection-refused by the fake opener

    # (record, expected label, expected status or None)
    cases = [
        ({"name": "A", "claim": "did x", "url": BASE + "/ok"}, "FACT", 200),
        ({"name": "B|pipe", "claimed_work": "a | b", "artifact_url": BASE + "/pipe"}, "FACT", 200),
        ({"name": "C", "claim": "c", "url": BASE + "/hop"}, "FACT", 200),
        ({"name": "D", "claim": "d", "url": BASE + "/missing"}, "UNKNOWN", 404),
        ({"name": "E", "claim": "e", "url": BASE + "/boom"}, "UNKNOWN", 500),
        ({"name": "F", "claim": "f", "url": BASE + "/forbidden"}, "UNKNOWN", 403),
        ({"name": "G", "claim": "g", "url": BASE + "/login"}, "UNKNOWN", 200),
        ({"name": "H", "claim": "h", "url": BASE + "/gate"}, "UNKNOWN", 200),
        ({"name": "I", "claim": "i", "url": BASE + "/slow"}, "UNKNOWN", ""),
        ({"name": "J", "claim": "j", "url": dead}, "UNKNOWN", ""),
        ({"name": "K", "claim": "k", "url": "file:///etc/passwd"}, "UNKNOWN", ""),
        ({"name": "L", "claim": "l"}, "UNKNOWN", ""),
        ({"name": "M", "claim": "m", "url": BASE + "/loop"}, "UNKNOWN", None),
        ({"name": "N", "claim": "n", "url": BASE + "/empty"}, "UNKNOWN", 204),
    ]
    records = [c[0] for c in cases]

    print("--- tool log ---")
    print("checking against %s via fake in-process opener (no sockets/DNS)" % BASE)
    rows = cc.check_records(records, timeout=0.8, log=print)
    print("--- checks ---")

    failures = []

    def check(name, ok):
        print(("PASS " if ok else "FAIL ") + name)
        if not ok:
            failures.append(name)

    for (rec, label, status), row in zip(cases, rows):
        ok = row["label"] == label
        if status is not None:
            ok = ok and row["http_status"] == status
        check("%s -> %s %s (got %s %s: %s)" % (rec["name"], label, status,
              row["label"], row["http_status"], row["detail"]), ok)

    by = {r["name"]: r for r in rows}
    check("timeout reason mentioned", "timeout" in by["I"]["detail"])
    check("refused connection reason mentioned", "connection error" in by["J"]["detail"])
    check("file scheme rejected", "not an http/https" in by["K"]["detail"])
    check("missing url reason", "no artifact URL" in by["L"]["detail"])
    check("FACT row keeps final URL", by["C"]["final_url"].endswith("/ok"))
    check("login redirect keeps final URL", by["H"]["final_url"].endswith("/signin"))

    # ---- host handling: IP literals (strings built from parts) ----
    lit = cc.is_ip_literal_host
    yes = [
        ("plain dotted quad", ip(127, 0, 0, 1)),
        ("dotted quad with port", ip(127, 0, 0, 1) + ":8080"),
        ("octal first part", ip("0177", 0, 0, 1)),
        ("leading-zero 8 in first part", ip("08", 0, 0, 1)),
        ("leading-zero 9 in last part", ip(127, 0, 0, "09")),
        ("octal and 8 mixed", ip("010", 0, 0, "018")),
        ("hex first part", ip("0x7f", 0, 0, 1)),
        ("0o prefix", ip("0o177", 0, 0, 1)),
        ("0b prefix", ip("0b1111111", 0, 0, 1)),
        ("leading plus", "+" + ip(127, 0, 0, 1)),
        ("underscore in part", ip("1_27", 0, 0, 1)),
        ("spaces around dots", " . ".join(["127", "0", "0", "1"])),
        ("trailing dot", ip(127, 0, 0, 1) + "."),
        ("two-part shorthand", ip(127, 1)),
        ("three-part shorthand", ip(127, 0, 1)),
        ("single decimal number", "2130706433"),
        ("IPv6 loopback bracketed", "[::1]"),
        ("IPv6 bracketed with port", "[::1]:8080"),
        ("IPv6 bare", "::1"),
        ("IPv6 with zone", "fe80::1%eth0"),
    ]
    for label, host in yes:
        check("%s seen as IP literal" % label, lit(host))

    no = [
        ("plain name", "example.invalid"),
        ("localhost", "localhost"),
        ("letters in quad", ip("a", "b", "c", "d")),
        ("first part over 255", ip(999, 0, 0, 1)),
        ("last part over 255 in 4-part", ip(1, 2, 3, 256)),
        ("five parts", ip(1, 2, 3, 4, 5)),
        ("leading underscore", ip("_1", 0, 0, 1)),
        ("double underscore", ip("1__2", 0, 0, 1)),
        ("bare 0x prefix", ip("0x", 0, 0, 1)),
        ("empty string", ""),
        ("unclosed bracket", "[::1"),
    ]
    for label, host in no:
        check("%s is not an IP literal" % label, not lit(host))

    check("preflight neutralized (returns '')",
          cc.preflight_host(urllib.parse.urlsplit("http://example.invalid/x")) == "")
    check("fake opener returns canned 200", fake_urlopen(
        urllib.request.Request(BASE + "/ok"), timeout=1).getcode() == 200)

    md = cc.to_markdown(rows)
    check("markdown has header + one line per record", len(md.strip().splitlines()) == len(rows) + 2)
    check("pipe in cell escaped", "B\\|pipe" in md)
    csv_text = cc.to_csv(rows)
    check("csv has header + rows", len(csv_text.strip().splitlines()) >= len(rows) + 1)
    check("json round-trips", len(json.loads(cc.to_json(rows))) == len(rows))

    # CLI end to end through a temp file (local filesystem only, no socket)
    with tempfile.TemporaryDirectory() as d:
        inp = os.path.join(d, "cards.json")
        outp = os.path.join(d, "out.csv")
        with open(inp, "w", encoding="utf-8") as f:
            json.dump(records[:2], f)
        rc = cc.main([inp, "--timeout", "1", "--format", "csv", "--out", outp])
        check("CLI returns 0", rc == 0)
        with open(outp, encoding="utf-8") as f:
            check("CLI wrote output", "FACT" in f.read())
        with open(inp, "w", encoding="utf-8") as f:
            f.write("{\"not\": \"a list\"}")
        check("CLI rejects non-list input with 2", cc.main([inp]) == 2)
        check("CLI rejects missing file with 2", cc.main([os.path.join(d, "none.json")]) == 2)

    print("--- %d failure(s) ---" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
