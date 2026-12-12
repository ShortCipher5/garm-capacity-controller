import base64
import unittest
from pathlib import Path

from check_turnover import snapshot
from collect_pair import TAG, WORKFLOW, collect
from verify import Invalid


class PairCapture(unittest.TestCase):
    def setUp(self):
        self.repo = "example/garm-qual-test"
        self.sha = "a" * 40
        self.case = "b" * 32
        self.info = dict(id=7, full_name=self.repo, private=True, archived=False, fork=False)
        self.workflow = dict(id=8, state="active", path=".github/workflows/" + WORKFLOW)
        self.tag = dict(ref="refs/tags/" + TAG, object=dict(type="commit", sha=self.sha))
        template = Path(__file__).with_name("garm-stock-pair.yml.template").read_bytes()
        self.source = dict(type="file", encoding="base64", content=base64.b64encode(template).decode())
        self.run = dict(id=9, repository=self.info, head_repository=self.info, workflow_id=8,
                        head_sha=self.sha, run_attempt=1, event="workflow_dispatch", head_branch=TAG,
                        display_title=f"garm-qual-{self.case}-b")
        self.listing = dict(total_count=1, workflow_runs=[self.run])
        self.job = dict(name="hold", id=10, run_id=9, run_attempt=1, head_sha=self.sha,
                        labels=["self-hosted", "garm-qual-pair-b"], status="queued",
                        runner_id=None, conclusion=None, completed_at=None)

    def capture(self, phase="queued"):
        replies = iter([self.info, self.workflow, self.tag, self.source, self.listing,
                        self.run, dict(total_count=1, jobs=[self.job])])
        return collect(self.repo, self.sha, self.case, "b", 9, phase, lambda path: next(replies))

    def test_consumer_reads_original(self):
        identity = dict(repo=self.repo, repo_id=7, run_head_sha=self.sha, run_id=9, attempt=1, job_id=10)
        self.assertEqual(snapshot(identity, self.capture())[0]["status"], "queued")
        self.job.update(status="completed", runner_id=11, conclusion="success",
                        started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:01:00Z")
        self.assertEqual(snapshot(identity, self.capture("completed"))[0]["runner_id"], 11)

    def test_reject_substitutions(self):
        for obj, field, value in [(self.info, "private", False), (self.workflow, "state", "disabled"),
                                  (self.source, "content", ""), (self.tag["object"], "sha", "d" * 40),
                                  (self.run, "run_attempt", 2), (self.run, "head_branch", "main"),
                                  (self.run, "display_title", "other"), (self.job, "runner_id", 1),
                                  (self.job, "labels", ["self-hosted"]), (self.job, "run_id", 3)]:
            with self.subTest(field=field):
                saved = obj[field]
                obj[field] = value
                with self.assertRaises(Invalid):
                    self.capture()
                obj[field] = saved
        self.listing.update(total_count=2, workflow_runs=[self.run, self.run])
        with self.assertRaises(Invalid):
            self.capture()

    def test_pair_correlation(self):
        from check_turnover import check_pair
        from test_turnover import fixture
        bundle, _ = fixture()
        for field, slot in (("waiting_initial", "b"), ("waiting_final", "b"), ("retiring_final", "a")):
            bundle[field]["run"].update(display_title=f"garm-qual-{self.case}-{slot}",
                                        run_attempt=1, workflow_id=8)
            bundle[field]["attempt_jobs"]["jobs"][0]["labels"] = ["self-hosted", "garm-qual-pair-" + slot]
        check_pair(bundle, self.case)
        bundle["waiting_final"]["run"]["workflow_id"] = 9
        with self.assertRaises(Invalid):
            check_pair(bundle, self.case)
        with self.assertRaises(Invalid):
            check_pair(bundle, "a" * 32)
