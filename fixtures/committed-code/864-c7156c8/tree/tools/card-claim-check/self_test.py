#!/usr/bin/env python3
"""Self-test for check_cards.py. No sockets, no DNS, no network at all.

Method (different from the two failed [redacted] server rewrites): there is
no real socket, no HTTP server and no resolver lookup anywhere in this file.
Instead check_cards.urlopen and check_cards.preflight_host are monkeypatched
with a fake in-process opener that returns canned responses - 200, 404, 500,
403, 204, redirects (to a good page and to a login page), a redirect loop,
a timeout and a connection-refused error - for URLs on a fake-invalid host
that is never actually contacted. A machine with no resolver, no loopback and
no network can therefore run this test.

Prints the tool's logged output, then each check; exits 0 only if all pass.
"""
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_cards as cc  # noqa: E402

BASE = "http://fake.invalid"  # never contacted: the fake opener intercepts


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

    # Host handling helpers still behave; preflight does no resolution.
    # The bracketed 4-part literal below is the previously red line: a
    # 4-part shorthand with leading-zero 8/9 parts (e.g. 08/09) made the
    # old int(p, 8) raise and the whole literal return False.
    check("[redacted] seen as IP literal", cc.is_ip_literal_host("[[redacted]]"))
    check("0177.0.0.1 seen as IP literal", cc.is_ip_literal_host("0177.0.0.1"))
    check("08.0.0.1 seen as IP literal", cc.is_ip_literal_host("08.0.0.1"))
    check("[redacted] seen as IP literal", cc.is_ip_literal_host("[redacted]"))
    check("010.0.0.018 seen as IP literal", cc.is_ip_literal_host("010.0.0.018"))
    check("0x7f.0.0.1 seen as IP literal", cc.is_ip_literal_host("0x7f.0.0.1"))
    check("[redacted] dotted quad seen as IP literal", cc.is_ip_literal_host("[redacted]"))
    check("::1 seen as IP literal", cc.is_ip_literal_host("[::1]"))
    check("plain name is not an IP literal", not cc.is_ip_literal_host("example.invalid"))
    check("999.0.0.1 is not an IP literal", not cc.is_ip_literal_host("999.0.0.1"))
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
