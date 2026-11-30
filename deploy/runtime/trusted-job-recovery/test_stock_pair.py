"""Synthetic contract tests only; no GitHub, Incus, secrets or production writes."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
import unittest
from unittest.mock import patch

import stock_pair as target


A = target.Job("fixture/a", 31, 1, 101)
B = target.Job("fixture/b", 32, 1, 102)
PROJECT = "garm-qual-test"
UA = "11111111-1111-4111-8111-111111111111"
UB = "22222222-2222-4222-8222-222222222222"
GA = "33333333-3333-4333-8333-333333333333"
GB = "44444444-4444-4444-8444-444444444444"
IA = ("runner-a", UA, GA, True)
IB = ("runner-b", UB, GB, True)
ARGV = ["--project", PROJECT, "--repo-a", A.repo, "--run-a", "31", "--attempt-a", "1", "--job-a", "101",
        "--repo-b", B.repo, "--run-b", "32", "--attempt-b", "1", "--job-b", "102"]


def api(job, status):
    assigned = status != "queued"
    return {"id": job.job, "run_id": job.run, "run_attempt": job.attempt,
            "run_url": f"https://api.github.com/repos/{job.repo}/actions/runs/{job.run}",
            "status": status, "head_sha": "c" * 40, "conclusion": "success" if status == "completed" else None,
            "runner_id": job.job + 100 if assigned else 0,
            "runner_name": ("runner-a" if job == A else "runner-b") if assigned else None,
            "started_at": ("2026-01-01T00:00:05Z" if job == A else "2026-01-01T00:01:05Z") if assigned else None,
            "completed_at": ("2026-01-01T00:01:00Z" if job == A else "2026-01-01T00:02:00Z")
            if status == "completed" else None}


def page(job):
    return {"total_count": 1, "jobs": [job]}


def observed(job, state):
    return job.read(lambda _: page(api(job, state)))


def project_guest(instance):
    return {"name": instance[0], "project": PROJECT, "status": "Running", "type": "container",
            "config": {"volatile.uuid": instance[1], "volatile.uuid.generation": instance[2],
                       "cloud-init.user-data": "SHOULD_NOT_ESCAPE"}}


class StockPair(unittest.TestCase):
    def test_synthetic_cli_reads_both_sources_and_keeps_scope_and_secrets(self):
        phases = ["in_progress", "queued", "completed", "in_progress", "completed", "completed"]
        rows = iter([[project_guest(IA)], [project_guest(IA)], [project_guest(IB)], [project_guest(IB)], [], []])
        def get(_token, path):
            job = A if "/fixture/a/" in path else B
            self.assertEqual(path, f"/repos/{job.repo}/actions/runs/{job.run}/attempts/1/jobs?per_page=100")
            return page(api(job, phases.pop(0)))
        def incus(path):
            if path == "/1.0/projects/" + PROJECT:
                return {"name": PROJECT, "config": {"limits.instances": "1"}}
            self.assertEqual(path, f"/1.0/instances?project={PROJECT}&recursion=1")
            return next(rows)
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"GARM_RECOVERY_ACTIONS_READ_TOKEN": "synthetic-secret"}), \
                patch.object(target, "fetch", side_effect=get), patch.object(target, "incus", side_effect=incus), \
                patch.object(target.time, "sleep"), redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(target.main(ARGV), 0)
        evidence = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([e["observed"] for e in evidence],
                         ["a_running_b_queued", "a_completed_original_b_running", "original_b_completed_project_empty"])
        self.assertEqual([e["b"]["id"] for e in evidence], [102] * 3)
        self.assertEqual(evidence[-1]["peak_sampled_instances"], 1)
        self.assertNotIn("SHOULD_NOT_ESCAPE", out.getvalue())
        self.assertNotIn("synthetic-secret", out.getvalue() + err.getvalue())
        self.assertIn("not proof", err.getvalue())

    def test_wrong_numeric_identity_repository_and_omitted_attempt(self):
        for key, v in (("id", 103), ("run_id", 33), ("run_attempt", 2), ("run_attempt", True),
                       ("run_url", "https://api.github.com/repos/fixture/c/actions/runs/32")):
            with self.subTest(key=key), self.assertRaises(target.Invalid):
                B.read(lambda _: page({**api(B, "queued"), key: v}))
        j = api(B, "queued")
        del j["run_attempt"]
        self.assertEqual(B.read(lambda _: page(j))["run_attempt"], 1)

    def test_unbounded_or_substitute_job_not_allowed(self):
        for payload in ({"total_count": 2, "jobs": [api(B, "queued")]},
                        {"total_count": 1, "jobs": [api(A, "queued"), api(B, "queued")]}):
            with self.assertRaises(target.Invalid):
                B.read(lambda _: payload)
        for k, v in (("conclusion", "cancelled"), ("conclusion", "failure"), ("runner_id", None)):
            with self.subTest(key=k), self.assertRaises(target.Invalid):
                B.read(lambda _: page({**api(B, "completed"), k: v}))

    def test_bad_cap_wrong_project_excess_count_missing_generation(self):
        good = {"name": PROJECT, "config": {"limits.instances": "1"}}
        guest = project_guest(IA)
        for p, r in (({"name": PROJECT, "config": {}}, []), (dict(good, name="other"), []),
                     (good, [guest, guest]), (good, [dict(guest, project="other")]),
                     (good, [dict(guest, config={"volatile.uuid": UA})])):
            with self.assertRaises(target.Invalid):
                target.inventory(PROJECT, lambda path: p if "/projects/" in path else r)

    def test_only_exact_alternate_project_ceiling(self):
        split = {"limits.containers": "1", "limits.virtual-machines": "0"}
        row = project_guest(IA)
        def read(config, guest):
            return target.inventory(PROJECT, lambda path: {"name": PROJECT, "config": config}
                                    if "/projects/" in path else [guest])
        self.assertEqual(read(split, row), IA)
        self.assertEqual(read({**split, "limits.instances": "1"}, row), IA)
        for config, guest in (({"limits.containers": "1"}, row), ({"limits.virtual-machines": "0"}, row),
                              ({**split, "limits.virtual-machines": "1"}, row),
                              ({**split, "limits.containers": "2"}, row),
                              ({**split, "limits.instances": "2"}, row), (split, dict(row, type="virtual-machine"))):
            with self.assertRaises(target.Invalid):
                read(config, guest)

    def test_bracketed_running_incarnation_required(self):
        ar, bq = observed(A, "in_progress"), observed(B, "queued")
        w = target.Witness()
        self.assertIsNone(w.step(ar, bq, None, IA))
        stopped = (*IA[:3], False)
        self.assertIsNone(w.step(ar, bq, stopped, stopped))
        self.assertEqual(w.phase, 0)
        self.assertIsNone(w.step(ar, bq, IB, IB))

    def test_retries_cannot_regress_replace_or_overlap(self):
        ar, bq = observed(A, "in_progress"), observed(B, "queued")
        ac, br = observed(A, "completed"), observed(B, "in_progress")
        for a, b, instance in ((ac, dict(br, started_at=ar["started_at"]), IB),
                               (ac, dict(br, runner_id=ar["runner_id"]), IB),
                               (ac, br, (IB[0], UA, GB, True)),
                               (observed(A, "queued"), bq, None),
                               (ac, observed(B, "completed"), None)):
            w = target.Witness()
            w.step(ar, bq, IA, IA)
            with self.assertRaises(target.Invalid):
                w.step(a, b, instance, instance)

    def test_additional_physical_incarnation_rejected(self):
        w = target.Witness()
        w.step(observed(A, "in_progress"), observed(B, "queued"), IA, IA)
        w.step(observed(A, "completed"), observed(B, "in_progress"), IB, IB)
        with self.assertRaises(target.Invalid):
            w.step(observed(A, "completed"), observed(B, "completed"), ("third", UA, GB, True), None)

    def test_same_repo_rejected_before_network(self):
        args = list(ARGV)
        args[args.index(B.repo)] = A.repo.upper()
        with redirect_stderr(io.StringIO()), patch.object(target, "fetch") as fetch:
            self.assertEqual(target.main(args), 1)
            fetch.assert_not_called()
