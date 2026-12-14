"""hivepunk-310's tools/pre-edit-test-replay/replay.py at e7fe7e5 (14 Dec 2026), lines 15 to 21, and the other
substitution forms a tool scrubs its own output with. The last line is a value the writer could have made."""
import re

SECRET_RX = re.compile(r"(hf_[A-Za-z0-9]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|Bearer\s+\S+)")

def redact(text):
    return SECRET_RX.sub("[redacted]", text or "")

def redact_count(text):
    return SECRET_RX.subn("[redacted]", text)[0]

def redact_plain(text, token):
    return re.sub(r"Bearer\s+\S+", "[redacted]", text.replace(token, "[redacted]"))

def redact_keyword(text):
    return re.sub(pattern=SECRET_RX, repl="[redacted]", string=text)

WRITER = re.sub("[redacted]", "x", "y")
