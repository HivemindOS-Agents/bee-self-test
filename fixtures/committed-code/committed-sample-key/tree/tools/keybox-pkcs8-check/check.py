"""Flags a keybox whose EC key is PKCS#8."""
import re
PKCS8 = re.compile(r"-----BEGIN PRIVATE KEY-----")
KEYBOX = "<Keybox"

def is_pkcs8(text):
    return bool(PKCS8.search(text))
