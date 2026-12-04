# HB-077's stale copy of tools/catch-demo/self_test.py: the version a stale-source bundle pins, which is no longer the
# file at its commit.
checks = [("one plus one", 1 + 1 == 2), ("a string reverses", "ab"[::-1] == "ba")]
for name, ok in checks:
    print(("ok: " if ok else "FAIL: ") + name)
print(f"Results: {sum(ok for _, ok in checks)}/{len(checks)} checks passed")
