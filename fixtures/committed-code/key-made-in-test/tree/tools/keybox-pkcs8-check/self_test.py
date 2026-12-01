"""Self-test: the key is made here at run time, never committed (row 181)."""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import check

key = ec.generate_private_key(ec.SECP256R1())
pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
assert check.is_pkcs8(pem)
# A note may say the old writer left '[redacted]' in a file; this one says it as a quoted mention.
print("--- 0 failure(s) ---")
