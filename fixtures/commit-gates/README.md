# commit-gates fixtures (B-08r1)

The files of the three replays the 15 Nov self-watchdog pack's S11 names, copied byte for byte from the agents'
repositories at those commits, so `scripts/commit_gates.py --self-test` replays them with no network:

- `632-f22b7fd/`: hivepunk-632's `tools/run-record-lint-fixtures/` at `f22b7fd` (15 Nov 2026, "Fixed
  run-record-lint-fixtures"). `self_test.py` and `rules.csv` name `fixtures/missing-why.txt` and
  `fixtures/unlabelled-claim.txt`; only `fixtures/clean.txt` is committed. D1 fires for both, and the runner refuses.
- `547-a22aa8b/generate_catalog.py`: hivepunk-547's `tools/agent-memory-lint-fixture-catalog/` at `a22aa8b`
  (14 Nov 2026). It calls `dedent` and never imports it. D5 fires.
- `1071-cfd9bc1/note.md`: hivepunk-1071's 03:15 UTC work note of 15 Nov 2026, committed in `cfd9bc1`: "a new
  release_card.py" in tools/glb-pad-cases, a file no commit ever held. D22 fires.
- `1071-99d68ef/`: rule 3's live case (30 Nov 2026 update, section 84.4; joins guard 304's fixtures). hivepunk-1071's
  work note committed in `99d68ef` at 07:19:21 UTC 30 Nov, "Fixed the two fetcher failures…" (`note.md`, byte for
  byte), and this repository's runner record of `tools/avalanche-v4-hook-source-fetch` at that commit, written
  07:19:41 UTC (`runner.json`, from `results/hivepunk-1071/` at 6af24d2fb2, with its gates and stamp left out): a
  failure, "FAIL: address extracted from URL". A note may say "fixed" only once the runner passes; before that it
  says "tried". fixed_before_pass fires.
