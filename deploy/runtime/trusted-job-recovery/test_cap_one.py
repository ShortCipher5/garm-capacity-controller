"""Deterministic credential-free fixed-pool contention tests."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import unittest

from check_cap_one import check
from verify import Invalid

NOW = datetime(2026, 12, 2, 1, 0, 22, tzinfo=timezone.utc)
PIN = "b" * 64
SCOPE = "c" * 64
LABEL = "garm-cap-one-fixtureonly012345"


def timed(second):
    return f"2026-12-02T01:00:{second:02d}Z"


def fixture():
    a = {"repo": "fixture-owner/fixture-repo", "repo_id": 9007199254740993,
         "run_id": 21, "attempt": 1, "run_head_sha": "a" * 40, "job_id": 31,
         "expected_runner_id": 41}
    b = {key: val for key, val in a.items() if key != "expected_runner_id"}
    b.update(run_id=22, job_id=32)

    def observation(identity, status, runner, created, second):
        repository = {"full_name": identity["repo"], "id": identity["repo_id"]}
        run = {"repository": repository, "head_repository": repository, "id": identity["run_id"],
               "run_attempt": identity["attempt"], "head_sha": identity["run_head_sha"], "workflow_id": 81,
               "created_at": timed(created)}
        job = {"id": identity["job_id"], "run_id": identity["run_id"], "run_attempt": identity["attempt"],
               "head_sha": identity["run_head_sha"], "labels": ["self-hosted", LABEL],
               "status": status, "runner_id": runner, "started_at": timed(1),
               "completed_at": None, "conclusion": None}
        return {"run": run, "attempt_jobs": {"jobs": [job], "total_count": 1},
                "observed_at": timed(second)}

    return {"schema": "isolated-fixed-cap-one-trace/v1", "scope_digest": SCOPE,
            "preflight_capture_sha256": PIN, "incus_version": "7.0.2", "stock_version": "v0.2.2",
            "workflow_id": 81, "canary_label": LABEL, "opened_at": timed(0), "expires_at": timed(59),
            "active_job": a, "queued_job": b, "active_before": observation(a, "in_progress", 41, 0, 6),
            "queued": observation(b, "queued", None, 8, 11),
            "active_after": observation(a, "in_progress", 41, 0, 14),
            "project_sample": {"scope_digest": SCOPE, "allocated_instances": 1,
                               "active_registration": 41, "observed_at": timed(12)}}


def validate(data, reviewed_capture=PIN, expected_bundle=None, now=NOW):
    raw = json.dumps(data, separators=(",", ":")).encode()
    check(raw, expected_bundle or hashlib.sha256(raw).hexdigest(), reviewed_capture, now)


class FixedCapOneTests(unittest.TestCase):
    def test_exact_isolated_overlap(self):
        validate(fixture())

    def test_different_review_packets_or_versions(self):
        data = fixture()
        for expected in ({"reviewed_capture": "d" * 64}, {"expected_bundle": "d" * 64}):
            with self.subTest(expected=expected), self.assertRaises(Invalid):
                validate(data, **expected)
        data["incus_version"] = "6.0.4"
        with self.assertRaises(Invalid):
            validate(data)

    def test_no_scope_timing_or_assignment_inference(self):
        for label, change in (
            ("foreign repo", lambda s: s["queued_job"].update(repo_id=42)),
            ("same run", lambda s: s["queued_job"].update(run_id=21)),
            ("different fixture", lambda s: s["active_after"]["run"].update(workflow_id=82)),
            ("more than one fixture job", lambda s: s["queued"]["attempt_jobs"].update(total_count=2)),
            ("foreign pool label", lambda s: s["queued"]["attempt_jobs"]["jobs"][0].update(labels=["self-hosted", "other"])),
            ("unbounded approval", lambda s: s.update(expires_at="2026-12-02T02:00:00Z")),
            ("assigned second", lambda s: s["queued"]["attempt_jobs"]["jobs"][0].update(runner_id=41)),
            ("not an active bracket", lambda s: s["active_after"]["attempt_jobs"]["jobs"][0].update(status="completed")),
            ("stale paired evidence", lambda s: s["active_after"].update(observed_at=timed(10))),
            ("unknown allocations", lambda s: s["project_sample"].update(allocated_instances=None)),
            ("two allocations", lambda s: s["project_sample"].update(allocated_instances=2)),
            ("bool allocation", lambda s: s["project_sample"].update(allocated_instances=True)),
            ("different project scope", lambda s: s["project_sample"].update(scope_digest="e" * 64)),
        ):
            data = deepcopy(fixture())
            change(data)
            with self.subTest(label=label), self.assertRaises(Invalid):
                validate(data)

    def test_workflow_run_creation_must_be_fresh_and_consistent(self):
        for label, change in (
            ("old still-queued run", lambda s: s["queued"]["run"].update(created_at="2026-12-02T00:59:59Z")),
            ("old active run", lambda s: [s[k]["run"].update(created_at="2026-12-02T00:59:59Z")
                                          for k in ("active_before", "active_after")]),
            ("queued run created after observation", lambda s: s["queued"]["run"].update(created_at=timed(12))),
            ("active run created after observation", lambda s: s["active_before"]["run"].update(created_at=timed(7))),
            ("changes between active reads", lambda s: s["active_after"]["run"].update(created_at=timed(1))),
            ("missing run creation", lambda s: s["queued"]["run"].pop("created_at")),
            ("active job starts before run creation", lambda s: [s[k]["run"].update(created_at=timed(2))
                                                               for k in ("active_before", "active_after")]),
        ):
            data = fixture()
            change(data)
            with self.subTest(label=label), self.assertRaises(Invalid):
                validate(data)

    def test_cannot_accept_after_window_closes(self):
        with self.assertRaises(Invalid):
            validate(fixture(), now=NOW.replace(minute=1))


if __name__ == "__main__":
    unittest.main()
