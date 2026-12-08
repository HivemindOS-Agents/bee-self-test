# A flaky tool's self-test (N-07): it passes the first time and fails once it finds the mark its first run left beside
# it, so its two runs in one sandbox disagree, which is a fail.
import pathlib

mark = pathlib.Path("ran-once")
first = not mark.exists()
mark.write_text("1")
print(("ok: " if first else "FAIL: ") + "the first run")
print(f"Results: {1 if first else 0}/1 checks passed")
raise SystemExit(0 if first else 1)
