"""Synthetic custody checks. No real child, runner or signer is started."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import unittest
from unittest.mock import patch

import sqv_candidate_custody as custody
import sqv_dynamic_closure as graph
import sqv_dynamic_helper as outer
import sqv_isolated_plan as plan
from sqv_staging_fds import Handoff
from test_sqv_dynamic_closure import BWRAP, _B, _canonical, _digest, _docs


class _Inner:
    cleartext_reader_fd = 50

    def borrow_handoff(self):
        return Handoff(tuple((p, fd) for fd, (p, _mode) in enumerate(plan._FILES, 51)),
                       70, 71, 72, 73)


class CandidateCustodyTest(unittest.TestCase):
    def setUp(self):
        manifest, self.files, aliases = _docs()
        self.manifest = _canonical(manifest)
        self.aliases = _canonical(aliases)
        self.events = []
        self.fail_on = None
        pins = ExitStack()
        self.addCleanup(pins.close)
        for module in (graph, outer, custody, plan):
            pins.enter_context(patch.object(module, "BWRAP_SHA256", manifest["launcher"]["sha256"]))
        pins.enter_context(patch.object(outer, "_sealed", self.sealed))
        pins.enter_context(patch.object(custody, "stage_candidate", self.inner))
        times = datetime(2026, 9, 18, tzinfo=timezone.utc)
        self.kwargs = dict(
            outer_manifest_sha256=_digest(self.manifest), outer_aliases_sha256=_digest(self.aliases),
            policy=b"policy", keyring=b"keyring", envelope=b"envelope",
            reference_time=times, not_before=times, not_after=times, policy_as_of=times, threshold=2,
        )

    @contextmanager
    def sealed(self, raw):
        fd = 10 + sum(event[0] == "outer-open" for event in self.events)
        if self.fail_on == fd:
            raise OSError("synthetic partial outer stage")
        self.events.append(("outer-open", fd, raw))
        try:
            yield fd
        finally:
            self.events.append(("outer-close", fd))

    @contextmanager
    def inner(self, archive, manifest, **kwargs):
        self.assertEqual((archive, manifest), (b"inner archive", b"inner manifest"))
        self.assertEqual(kwargs, dict(policy=b"policy", keyring=b"keyring", envelope=b"envelope"))
        self.events.append(("inner-open",))
        try:
            yield _Inner()
        finally:
            self.events.append(("inner-close",))

    def hold(self, **kw):
        return custody.hold_candidate_sqv(
            self.manifest, self.files, self.aliases, b"inner archive", b"inner manifest",
            **(self.kwargs | kw),
        )

    def test_outer_graph_and_stage_share_detached_snapshot(self):
        originals = self.files.copy()
        real_check = custody.check_candidate_dynamic_graph

        def check(manifest, files, aliases, **kw):
            self.assertIsNot(files, self.files)
            self.assertIs(files[_B], originals[_B])
            result = real_check(manifest, files, aliases, **kw)
            # Force caller-side drift exactly after graph acceptance.
            self.files.clear()
            self.files[_B] = b"changed"
            return result

        with patch.object(custody, "check_candidate_dynamic_graph", check), self.hold() as held:
            self.assertEqual(len(held.outer_graph.objects), 4)
            self.assertEqual(held.outer.launcher_fd, 10)
            self.assertEqual(held.plan.argv[0], BWRAP)
            self.assertEqual(held.plan.cleartext_writer_fd, 73)
            self.assertEqual(set(held.plan.pass_fds), set(held.inner.borrow_handoff().pass_fds))
            self.assertEqual([e[2] for e in self.events if e[0] == "outer-open"],
                             [originals[path] for path, _ in held.outer_graph.objects])
            self.assertEqual(self.events[-1], ("inner-open",))
        self.assertEqual(self.events[-5:], [("inner-close",)] + [("outer-close", i) for i in range(13, 9, -1)])

    def test_rejects_byte_and_reviewed_alias_drift_before_staging(self):
        with self.assertRaisesRegex(ValueError, "alias manifest pin"), self.hold(outer_aliases_sha256="1" * 64):
            self.fail("unreviewed aliases staged")
        self.files[_B] = self.files[_B][:-1] + b"x"
        with self.assertRaisesRegex(ValueError, "digest differs"), self.hold():
            self.fail("changed bytes staged")
        self.files[_B] = bytearray(self.files[_B])
        with self.assertRaisesRegex(ValueError, "immutable"), self.hold():
            self.fail("mutable bytes gained custody")
        self.assertEqual(self.events, [])

    def test_partial_outer_stage_releases_earlier_descriptors(self):
        self.fail_on = 12
        with self.assertRaisesRegex(OSError, "partial outer"), self.hold():
            self.fail("partial scope escaped")
        self.assertEqual([e[:2] for e in self.events],
                         [("outer-open", 10), ("outer-open", 11), ("outer-close", 11), ("outer-close", 10)])

    def test_inner_stage_or_plan_failure_releases_outer_descriptors(self):
        @contextmanager
        def broken_stage(*_args, **_kwargs):
            raise OSError("synthetic inner stage")
            yield

        with patch.object(custody, "stage_candidate", broken_stage):
            with self.assertRaisesRegex(OSError, "inner stage"), self.hold():
                self.fail("failed inner stage escaped")
        self.assertEqual(self.events[-4:], [("outer-close", i) for i in range(13, 9, -1)])
        self.events.clear()
        with self.assertRaisesRegex(ValueError, "signature threshold"), self.hold(threshold=0):
            self.fail("uncompiled plan escaped")
        self.assertEqual(self.events[-5:], [("inner-close",)] + [("outer-close", i) for i in range(13, 9, -1)])

    def test_consumer_error_releases_full_scope(self):
        with self.assertRaisesRegex(RuntimeError, "consumer failure"), self.hold():
            raise RuntimeError("consumer failure")
        self.assertEqual(self.events[-5:], [("inner-close",)] + [("outer-close", i) for i in range(13, 9, -1)])
