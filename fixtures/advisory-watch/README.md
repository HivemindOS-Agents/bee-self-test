Guard 337 (30 Nov 2026 update, row 144): canned GitHub advisory answers and day files for tests/test_advisory_watch.py.

- reviewed-2026-11-30.json: GET /advisories?type=reviewed&sort=published&direction=desc, its first two items as served
  at 13:05 UTC 30 Nov 2026 (the newest, GHSA-rj59-9f77-mvg5, published 22:54:30 UTC 25 Nov), cut to the fields read.
- unreviewed-page.json: three items of the unreviewed feed of the same hour (the live count since 25 Nov was over 1,000).
- repo-servers.json: modelcontextprotocol/servers' /security-advisories, four of its published advisories, among them
  GHSA-6663-fm5v-gqm5, which the global advisory API answered 404 for.
- drought-no-escalation.jsonl: a Monday's day file with a 110 h old reviewed feed and no escalation note (must fail).
- empty-feed-all-clear.jsonl: a day file whose reviewed feed was empty and which says "0 findings, ok" (must fail).
- releases-inspector.json: two releases shaped as GET /repos/<repo>/releases serves them, CONSTRUCTED for the test (tag
  names, dates and notes are not a real read): one whose notes have a "Security fixes" heading naming a GHSA, which the
  scan tracks, and one with none, which it does not (guard 337 part b).
- seen-links-empty.json: a seen-links list with no link, for the CLI exit-code test.
