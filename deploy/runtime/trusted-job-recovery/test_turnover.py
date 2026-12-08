import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy

from check_turnover import Invalid, check
from test_verify import NOW, bind, fixtures


def fixture():
    p, r, run, jobs = fixtures()
    receipt_raw = bind(p, r)
    waiting_job = jobs["jobs"][1]
    q = dict(waiting_job, status="queued", conclusion=None, completed_at=None,
             started_at=None, runner_id=None)
    prior = {k: p[k] for k in ("repo", "repo_id", "run_id", "attempt", "job_id", "run_head_sha",
                               "expected_runner_id", "scope_digest")}
    prior.update(repo="fixture-org/other", repo_id=p["repo_id"]-5, run_id=p["run_id"]+10,
                 job_id=p["job_id"]+10, expected_runner_id=p["expected_runner_id"]+10,
                 retired_reservation_digest=r["retired_reservation_digest"])
    rid = dict(full_name=prior["repo"], id=prior["repo_id"])
    orig_run = dict(run, repository=rid, head_repository=rid, id=prior["run_id"])
    orig_job = dict(waiting_job, id=prior["job_id"], run_id=prior["run_id"],
                    runner_id=prior["expected_runner_id"], started_at="2026-11-25T11:44:00Z",
                    completed_at="2026-11-25T11:49:00Z")
    def snap(record, job, at):
        return dict(run=deepcopy(record), attempt_jobs=dict(jobs=[deepcopy(job)], total_count=1),
                    observed_at="2026-11-25T" + at + "Z")
    return (dict(schema="two-repository-turnover-v1", waiting_policy=p, retiring_binding=prior,
                 waiting_initial=snap(run, q, "11:45:02"), waiting_final=snap(run, waiting_job, "11:52:00"),
                 retiring_final=snap(orig_run, orig_job, "11:50:00")), receipt_raw)


def verify(bundle, receipt):
    raw = json.dumps(bundle).encode()
    return check(raw, receipt, hashlib.sha256(raw).hexdigest(), NOW)


class OfflineTurnover(unittest.TestCase):
    def test_two_successes_competing_and_ordered(self):
        verify(*fixture())

    def test_cli_local_only_no_credentials(self):
        bundle, receipt = fixture()
        # Replay yesterday so this entry-point test is independent of the CI date.
        day = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()
        bundle = json.loads(json.dumps(bundle).replace("2026-11-25", day))
        receipt = receipt.replace(b"2026-11-25", day.encode())
        bundle["waiting_policy"]["receipt_sha256"] = hashlib.sha256(receipt).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            b, r = root / "bundle", root / "receipt"
            raw = json.dumps(bundle).encode()
            b.write_bytes(raw)
            r.write_bytes(receipt)
            cmd = [sys.executable, "-B", str(Path(__file__).with_name("check_turnover.py")),
                   "--bundle", str(b), "--receipt", str(r),
                   "--reviewed-bundle-sha256", hashlib.sha256(raw).hexdigest()]
            run = subprocess.run(cmd, env={}, capture_output=True, timeout=5)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn(b"NOT established", run.stdout)
            r.write_bytes(receipt + b" ")
            run = subprocess.run(cmd, env={}, capture_output=True, timeout=5)
            self.assertEqual(run.returncode, 1)
            self.assertIn(b"receipt digest mismatch", run.stderr)
            self.assertNotIn(b"fixture-org", run.stderr)
            self.assertNotIn(b"CONSISTENT", run.stdout)

            # Reuse the exact same successful GitHub job records. A lost ACK has
            # no receipt file, the stock hold has empty stdout, and an observer
            # hold may have only an in-process status. Even a correctly pinned
            # digest of non-receipt bytes cannot convert these into retirement.
            for status, receipt_data, expected in (
                ("lost ACK", None, b"cannot read reviewed files"),
                ("empty stock callback output", b"", b"invalid JSON document"),
                ("held retirement status",
                 b'{"status":"awaiting_job_settlement","detail":"accepted_work_not_settled"}',
                 b"invalid retirement receipt"),
            ):
                with self.subTest(status=status):
                    if receipt_data is None:
                        r.unlink()
                    else:
                        r.write_bytes(receipt_data)
                        bundle["waiting_policy"]["receipt_sha256"] = hashlib.sha256(receipt_data).hexdigest()
                        raw = json.dumps(bundle).encode()
                        b.write_bytes(raw)
                        cmd[-1] = hashlib.sha256(raw).hexdigest()
                    run = subprocess.run(cmd, env={}, capture_output=True, timeout=5)
                    self.assertEqual(run.returncode, 1, run.stderr)
                    self.assertIn(expected, run.stderr)
                    self.assertNotIn(b"fixture-org", run.stderr)
                    self.assertEqual(run.stdout, b"")

    def test_artifact_identity(self):
        b, r = fixture()
        with self.assertRaises(Invalid):
            check(json.dumps(b).encode(), r, "0" * 64, NOW)
        with self.assertRaises(Invalid):
            verify(b, r + b" ")

    def test_bad_scope_ancestry_windows_and_status(self):
        cases = [
            ("retiring_binding", "retired_reservation_digest", "9"*64),
            ("retiring_binding", "scope_digest", "f"*64),
            ("retiring_binding", "repo", "Fixture-Org/Recovery-Fixture"),
            ("retiring_binding", "repo_id", fixtures()[0]["repo_id"]),
            ("retiring_binding", "expected_runner_id", fixtures()[0]["expected_runner_id"]),
            ("retiring_final.job", "runner_id", True),
            ("retiring_final.job", "conclusion", "failure"),
            ("retiring_final.job", "completed_at", "2026-11-25T11:51:00Z"),
            ("retiring_final.job", "started_at", "2026-11-25T11:45:02Z"),
            ("waiting_initial", "observed_at", "2026-11-25T11:49:00Z"),
            ("waiting_initial.job", "id", 1),
            ("waiting_initial.job", "status", "in_progress"),
            ("waiting_initial.job", "runner_id", False),
            ("waiting_initial.job", "runner_id", 123),
            ("waiting_initial.job", "run_attempt", 1),
            ("waiting_final.job", "started_at", "2026-11-25T11:51:00Z"),
            ("waiting_final.job", "started_at", "2026-11-25T11:51:31Z"),
            ("waiting_final.job", "completed_at", "2026-11-25T11:52:01Z"),
            ("waiting_final.job", "conclusion", "cancelled"),
            ("waiting_final.job", "status", "in_progress"),
            ("waiting_final.run", "head_repository", {"id":1, "full_name":"o/r"}),
            ("waiting_initial", "observed_at", "2026-11-25T11:50:00+00:00"),
            ("waiting_initial", "observed_at", "2026-11-26T11:45:00Z"),
        ]
        for path, field, value in cases:
            with self.subTest(path=path, field=field, value=value):
                b, r = fixture()
                part, _, child = path.partition(".")
                obj = b[part]
                if child == "job":
                    obj = obj["attempt_jobs"]["jobs"][0]
                if child == "run":
                    obj = obj["run"]
                obj[field] = value
                with self.assertRaises(Invalid):
                    verify(b, r)

    def test_no_queue_inference_from_final_record(self):
        b, r = fixture()
        del b["waiting_initial"]["attempt_jobs"]["jobs"][0]["runner_id"]
        with self.assertRaises(Invalid):
            verify(b, r)
