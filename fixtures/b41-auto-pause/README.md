# B-41r: the automatic pause, proved in a dry run (1 Dec 2026)

The 16 Nov checklist's B-41 asks: "a recorded 429 fixture produces a global pause row in a dry run". This folder is
that run's receipt.

- `recorded-429.html`: GitHub's abuse-detection page, as 632's research step got it on 16 Nov 2026 (its run
  judgement, hivepunk-632 `e676ccf`, trace items t2 and t3).
- The run: the agents service's own code (`outsideSignalFetch` in the private hivepunkz-agents service, test
  `B-41r: a recorded abuse 429 on an agent's write, in a dry run over bee-scouts' live pauses file, ...`), with that page
  answered to an agent's write on github.com at 2026-12-01 15:00 UTC, over bee-scouts' `outside/` as it stood on 1 Dec
  (its one open global row from 16 Nov). Every write went to the test, none to GitHub.
- `pauses.jsonl` and `PAUSE`: what the run wrote. The 16 Nov row is unchanged, and one global row was added:
  `"scope":"global","channel":"all","subject":"*","setBy":"host"`, trigger "GitHub answered 429 (abuse detection) to an
  agent's write on github.com, 2026-12-01. ...". It is written before the answer is handed back to the step, and every
  further GitHub request from that instance is refused unsent for 15 minutes.

Checked with bee-scouts' own `scripts/check_outside.py` on a copy of bee-scouts with these two files committed over its
`outside/`: exit 0, `"pauses": 2, "open": 2, "globalOpen": true, "problems": []`, against the whole history (3
versions) and against the live 1 Dec file alone. To check it again:

```
git clone https://github.com/HivemindOS-Agents/bee-scouts.git && cd bee-scouts
cp ../bee-self-test/fixtures/b41-auto-pause/pauses.jsonl outside/pauses.jsonl
cp ../bee-self-test/fixtures/b41-auto-pause/PAUSE outside/PAUSE
git commit -qam "dry run" && python3 scripts/check_outside.py    # exit 0
```

What it does not show: a live 429 writing a row. None has come since 16 Nov, so bee-scouts' `pauses.jsonl` still holds
the one 16 Nov row. A page read's 429 (from a Worker's shared address) sets no pause by design; only GitHub telling an
agent's write to stop does.
