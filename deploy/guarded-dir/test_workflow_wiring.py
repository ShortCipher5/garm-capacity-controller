import os
import re
import unittest

WORKFLOW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".github", "workflows", "production-entry-child.yml")


class WorkflowWiringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, "r", encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_dispatch_only_and_two_jobs(self):
        self.assertIn("workflow_dispatch:", self.text)
        self.assertNotIn("pull_request:", self.text)
        self.assertNotIn("push:", self.text)
        jobs = re.findall(r"^  ([a-z-]+):\n", self.text, re.M)
        self.assertEqual(jobs, ["disposable-gate", "report"])

    def test_report_job_alone_holds_status_write(self):
        report = self.text.split("  report:")[1]
        self.assertIn("statuses: write", report)
        gate = self.text.split("  report:")[0]
        self.assertNotIn("statuses: write", gate)
        self.assertIn("needs: disposable-gate", report)
        self.assertIn("if: always()", report)

    def test_candidate_step_has_no_token(self):
        candidate = self.text.split("Run the exact production allocation entry child")[1]
        self.assertIn('GH_TOKEN: ""', candidate)
        self.assertIn('GITHUB_TOKEN: ""', candidate)

    def test_candidate_execution_uses_trusted_verifier(self):
        self.assertIn("../deploy/guarded-dir/verify_production_entry_child.sh", self.text)
        self.assertIn("path: candidate", self.text)
        self.assertIn("working-directory: candidate", self.text)

    def test_environment_gate_declared(self):
        self.assertIn("environment: production-entry-gate", self.text)


if __name__ == "__main__":
    unittest.main()
