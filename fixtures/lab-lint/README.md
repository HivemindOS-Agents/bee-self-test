Guard 439's lint fixtures (row 207). The forbidden strings are never plain text in this repository, so the cases
that hold them are base64: `cases.b64` (a JSON list of {text, kinds}) and `planted.b64` (one line with one planted
word, which must fail `lab_preseed.py --lint-text`). `clean.txt` is a clean line, which must pass. The hashes the lint
matches are in `scripts/lint_hashes.json`.
