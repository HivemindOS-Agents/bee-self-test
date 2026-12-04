"""Row 217 (guard 451, 3 Dec 2026 add-on): host-checks.yml runs its enforced security guards in a job of their own, with
its own live-gate verdict, so a failing report-only check in the fixtures job cannot hide them. This reads the workflow
as text (no YAML library) and fails when one of them moves back, or the job loses its verdict.

  python3 -m unittest discover -s tests -p 'test_security_job.py'"""
import pathlib, re, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/host-checks.yml"
SECURITY = ["HB-087 launch_fix_guards", "guard 330 org branch rules", "guard 331 twigpine mirror lag", "guard 320 fail_closed org",
            "guards 403 405 committed_code org", "guards 401 402 holder_wording reppo"]
RUN = re.compile(r'live_gate\.py run "([^"]+)"')


def jobs(text):
    """{job name: its text}, split on the two-space job keys under `jobs:`."""
    body = text.split("\njobs:\n", 1)[1]
    out, name = {}, None
    for line in body.splitlines():
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            name = m.group(1)
            out[name] = []
        elif name:
            out[name].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def problems(text):
    found = jobs(text)
    sec = found.get("security")
    if sec is None:
        return ["host-checks.yml has no security job"]
    bad = []
    for job, body in found.items():
        for check in RUN.findall(body):
            if check in SECURITY and job != "security":
                bad.append(f"{check} runs in the {job} job, not the security job")
    for check in SECURITY:
        if check not in RUN.findall(sec):
            bad.append(f"{check} is not run in the security job")
    steps = re.split(r"\n      - ", sec)
    last = steps[-1] if steps else ""
    if "live_gate.py verdict" not in last or "!cancelled()" not in last:
        bad.append("the security job does not end with its own live-gate verdict that runs after a failed step")
    return bad


class SecurityJob(unittest.TestCase):
    def test_the_workflow_as_it_stands(self):
        self.assertEqual(problems(WORKFLOW.read_text()), [])

    def test_a_guard_moved_back_into_fixtures_fails(self):
        text = WORKFLOW.read_text().replace("  fixtures:\n", '  fixtures:\n    # x\n      - run: python3 scripts/live_gate.py run "guard 330 org branch rules" -- true\n', 1)
        self.assertIn("guard 330 org branch rules runs in the fixtures job, not the security job", problems(text))

    def test_a_missing_verdict_fails(self):
        text = WORKFLOW.read_text().replace("python3 scripts/live_gate.py verdict\n  check-strength:", "true\n  check-strength:", 1)
        self.assertIn("the security job does not end with its own live-gate verdict that runs after a failed step", problems(text))


if __name__ == "__main__":
    unittest.main()
