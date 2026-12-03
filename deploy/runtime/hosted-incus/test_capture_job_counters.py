"""Regression tests for the Incus CLI wire and incarnation evidence."""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "capture_job_counters", Path(__file__).with_name("capture-job-counters.py")
)
CAPTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CAPTURE)


class CaptureJobCountersTest(unittest.TestCase):
    def test_raw_query_scopes_project_in_uri(self):
        with patch.object(CAPTURE, "incus", return_value=b'{"status":"Running"}') as incus:
            self.assertEqual(
                CAPTURE.query("local:/1.0/instances/garm-ci-smoke/state", "garm-ci-project"),
                json.loads(b'{"status":"Running"}'),
            )
            incus.assert_called_once_with(
                "query", "local:/1.0/instances/garm-ci-smoke/state?project=garm-ci-project"
            )

    def test_replacement_between_metadata_reads_is_rejected(self):
        def metadata(generation):
            return {
                "name": "garm-ci-smoke",
                "type": "container",
                "status": "Running",
                "project": "garm-ci-project",
                "config": {
                    "volatile.uuid": "4f01c4b0-a743-4f31-affd-70e7d4452afe",
                    "volatile.uuid.generation": generation,
                },
            }

        stages = []
        state = {"pid": 42, "status": "Running", "status_code": 103}
        before = metadata("d9826efe-6580-4ac1-b3f9-f750a2c3524f")
        after = metadata("d9826efe-6580-4ac1-b3f9-f750a2c35250")
        with (
            patch.object(CAPTURE, "query", side_effect=[before, state, state, after]) as query,
            patch.object(CAPTURE, "process_ticks", return_value=11),
            self.assertRaisesRegex(ValueError, "incarnation changed"),
        ):
            CAPTURE.capture("garm-ci-smoke", "garm-ci-project", observe_stage=stages.append)
        self.assertEqual(query.call_count, 4)
        self.assertEqual(stages, ["instance-metadata", "initial-state", "initial-process-start",
                                  "confirm-state-and-process", "confirm-incarnation"])

    def test_main_reports_only_fixed_phase_and_refuses_or_writes(self):
        guest, project = "garm-ci-smoke", "garm-ci-project"
        secret = "sensitive text that must not appear"
        for failure in (None, "before-sample", "after-sample"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                destination = Path(root) / "counter.json"
                env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": root}
                argv = ["counter", guest, project, str(destination)]

                samples = 0

                def scope_test(name, scope, *, observe_stage):
                    nonlocal samples
                    samples += 1
                    self.assertEqual((name, scope), (guest, project))
                    observe_stage("initial-state")
                    failed_index = {"before-sample": 1, "after-sample": 2}.get(failure)
                    if samples == failed_index:
                        raise OSError(secret)
                    return {"cpu_ns": 42}

                with (patch.dict(os.environ, env), patch.object(sys, "argv", argv),
                      patch.object(CAPTURE, "capture", side_effect=scope_test) as capture,
                      patch.object(CAPTURE, "incus") as incus, patch.object(CAPTURE.time, "sleep")):
                    if failure:
                        with self.assertRaises(SystemExit) as refused:
                            CAPTURE.main()
                        self.assertEqual(
                            str(refused.exception),
                            f"could not capture disposable guest counter evidence: {failure}/initial-state",
                        )
                        self.assertNotIn(secret, str(refused.exception))
                        self.assertFalse(destination.exists())
                        self.assertEqual(capture.call_count, 1 if failure == "before-sample" else 2)
                        self.assertEqual(incus.call_count, 0 if failure == "before-sample" else 1)
                    else:
                        CAPTURE.main()
                        self.assertEqual(json.loads(destination.read_text()), [{"cpu_ns": 42}, {"cpu_ns": 42}])
                        self.assertEqual(capture.call_count, 2)
                        incus.assert_called_once()
