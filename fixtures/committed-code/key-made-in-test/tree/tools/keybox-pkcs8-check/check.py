import re
PKCS8 = re.compile(r"-----BEGIN PRIVATE KEY-----")

def is_pkcs8(text):
    return bool(PKCS8.search(text))
