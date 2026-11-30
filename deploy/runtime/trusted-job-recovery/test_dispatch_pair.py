import base64
import unittest

import dispatch_pair as driver
from verify import Invalid


class DisposablePair(unittest.TestCase):
    def setUp(self):
        self.targets = [("fixture/garm-qual-a", "a" * 40), ("fixture/garm-qual-b", "b" * 40)]
        self.posts = []
        self.duplicate = False
        self.changed = False
        self.wrong_label = False
        self.finished = False
        self.retry = False
        self.disabled_b = False
        self.template = b"fixture"

    def get(self, path):
        slot = "a" if "fixture/garm-qual-a" in path else "b"
        n = 1 if slot == "a" else 2
        repo, sha = self.targets[n - 1]
        if path == "/repos/" + repo:
            return {"full_name": repo, "private": True, "fork": False, "archived": False}
        if path.endswith("/actions/workflows/" + driver.WORKFLOW):
            return {"path": ".github/workflows/" + driver.WORKFLOW,
                    "state": "disabled_manually" if self.disabled_b and slot == "b" else "active"}
        if "/git/ref/tags/" in path:
            return {"ref": "refs/tags/" + driver.TAG, "object": {"type": "commit", "sha": sha}}
        if "/contents/" in path:
            content = b"other" if self.changed and slot == "b" else self.template
            return {"type": "file", "encoding": "base64", "content": base64.b64encode(content).decode()}
        if "/workflows/" in path:
            row = {"id": n, "display_title": "garm-qual-key-" + slot, "run_attempt": 2 if self.retry else 1,
                   "head_sha": sha, "event": "workflow_dispatch", "repository": {"full_name": repo}}
            return {"workflow_runs": [row, row] if self.duplicate else [row]}
        if "/attempts/1/jobs" not in path:
            raise AssertionError("unexpected fixture read")
        row = {"id": 100 + n, "run_id": n, "run_url": f"https://api.github.com/repos/{repo}/actions/runs/{n}",
               "head_sha": sha, "run_attempt": 1, "name": "hold", "labels": [
                   "self-hosted", "wrong" if self.wrong_label else "garm-qual-pair-" + slot],
               "status": "queued"}
        if slot == "a":
            row.update(status="in_progress", runner_name="guest", runner_id=80,
                       started_at="2026-01-01T00:00:01Z")
            if self.finished:
                row.update(status="completed", conclusion="success", completed_at="2026-01-01T00:00:10Z")
        return {"total_count": 1, "jobs": [row]}

    def run_pair(self, inv=None):
        return driver.prepare("garm-qual-test", self.targets, self.template, "key", self.get,
                              lambda repo, key, slot: self.posts.append(slot),
                              inv or (lambda: ("guest", "uuid", "gen", True) if self.posts else None),
                              sleep=lambda _: self.fail("unexpected polling"))

    def test_exact_jobs_on_original_attempt(self):
        a, b = self.run_pair()
        self.assertEqual(self.posts, ["a", "b"])
        self.assertEqual((a.repo, a.job, b.repo, b.job), (self.targets[0][0], 101, self.targets[1][0], 102))

    def test_no_dispatch_until_both_templates_and_empty_project_checked(self):
        self.changed = True
        with self.assertRaises(Invalid):
            self.run_pair()
        self.changed = False
        self.disabled_b = True
        with self.assertRaises(Invalid):
            self.run_pair()
        self.disabled_b = False
        with self.assertRaises(Invalid):
            self.run_pair(lambda: ("old-guest", "uuid", "gen", False))
        self.assertEqual(self.posts, [])

    def test_never_dispatch_b_after_ambiguous_wrong_or_expired_a(self):
        for flag in ("duplicate", "changed", "wrong_label", "finished", "retry"):
            with self.subTest(flag=flag):
                setattr(self, flag, True)
                self.posts.clear()
                with self.assertRaises(Invalid):
                    self.run_pair()
                self.assertNotIn("b", self.posts)
                setattr(self, flag, False)

    def test_lost_dispatch_ack_is_not_retried(self):
        def drop_ack(repo, key, slot):
            self.posts.append(slot)
            raise Invalid("dispatch outcome unknown")
        with self.assertRaisesRegex(Invalid, "outcome unknown"):
            driver.prepare("garm-qual-test", self.targets, self.template, "key", self.get,
                           drop_ack, lambda: None)
        self.assertEqual(self.posts, ["a"])

    def test_reject_unscoped_or_malformed_targets(self):
        for name in ("fixture/production", "fixture/garm-qual-a?x", "fixture/garm-qual-a/extra"):
            with self.assertRaises(Invalid):
                driver.validated(name, "0" * 40)
        with self.assertRaises(Invalid):
            driver.validated(self.targets[0][0], "main")


if __name__ == "__main__":
    unittest.main()
