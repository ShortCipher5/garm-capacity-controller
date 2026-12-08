"""No real key, archive, verifier executable, installation, or network."""
from contextlib import contextmanager
from dataclasses import replace
import fcntl
import hashlib
import os
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch

import rust_release_handoff as h


COMMIT = "12" * 20
PRIMARY = "ab" * 20
SUBKEY = "cd" * 20
NOW = 1796169600
ARTIFACT = h.XZ + b"synthetic bytes, not a Rust executable or archive\n" * 24000
MANIFEST_SIGNATURE = h.ASC + b"fixture A, not OpenPGP\n"
ARCHIVE_SIGNATURE = h.ASC + b"fixture B, not OpenPGP\n"
ROLES = ("manifest_fd", "manifest_signature_fd", "archive_fd", "archive_signature_fd")


def measured(data):
    return h.BytePin(len(data), hashlib.sha256(data).hexdigest())


def manifest(*, date=h.RELEASE_DATE, version=h.VERSION, commit=COMMIT,
             target=h.TARGET, url=h.ARCHIVE_URL, digest=None, available="true"):
    return (
        f'manifest-version = "2"\ndate = "{date}"\n'
        f'[pkg.rust]\nversion = "{version} (123456789 2026-11-26)"\n'
        f'git_commit_hash = "{commit}\\n"\n'
        f'[pkg.rust.target.{target}]\navailable = {available}\n'
        f'xz_url = "{url}"\nxz_hash = "{digest or measured(ARTIFACT).sha256}"\n'
    ).encode("utf-8")


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.inputs = {}
        self.calls = []
        self.install()

    def _sealed(self, data, *, seals=h.SEALS):
        backing = os.memfd_create("handoff-synthetic", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, backing)
        self.assertEqual(os.write(backing, data), len(data))
        fcntl.fcntl(backing, h.F_ADD_SEALS, seals)
        readonly = os.open(f"/proc/self/fd/{backing}", os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, readonly)
        return readonly, backing

    def install(self, *, manifest_bytes=None, archive_bytes=ARTIFACT, detached_manifest=MANIFEST_SIGNATURE,
                detached_archive=ARCHIVE_SIGNATURE):
        if manifest_bytes is None:
            manifest_bytes = manifest()
        payloads = manifest_bytes, detached_manifest, archive_bytes, detached_archive
        self.inputs = {name: self._sealed(data)[0] for name, data in zip(ROLES, payloads, strict=True)}
        self.review = h.Review(COMMIT, *(measured(x) for x in payloads), PRIMARY, SUBKEY, NOW - 20, NOW - 10, NOW + 40)

    def exact_mock(self, purpose, message, signature, *, verification_epoch, policy_epoch, deadline):
        self.calls.append(purpose)
        self.assertGreater(deadline, 0)
        def pin(fd):
            size = os.fstat(fd).st_size
            return measured(os.pread(fd, size, 0))
        return h.SignatureFact(purpose, pin(message), pin(signature), PRIMARY, SUBKEY, verification_epoch, policy_epoch)

    def request(self, **kwargs):
        return h.hold_verified_rust_archive(**({**self.inputs, "review": self.review, "now_epoch": NOW,
                                                 "verify": self.exact_mock} | kwargs))

    def refuses(self, **kwargs):
        with self.assertRaises(h.HandoffRefused):
            with self.request(**kwargs):
                self.fail("refused bytes reached the consumer")

    def test_two_exact_checks_emit_same_held_archive_only_within_scope(self):
        # Verifier uses same inode as final borrowed descriptor, not a pathname.
        observed = []
        def verify(purpose, msg, sig, **policy):
            self.assertEqual(fcntl.fcntl(msg, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            observed.append(os.fstat(msg).st_ino)
            return self.exact_mock(purpose, msg, sig, **policy)
        with self.request(verify=verify) as handoff:
            self.assertEqual(handoff.source_commit, COMMIT)
            self.assertEqual(handoff.pin, measured(ARTIFACT))
            self.assertEqual(os.pread(handoff.fd, 64, 0), ARTIFACT[:64])
            self.assertEqual(os.fstat(handoff.fd).st_ino, os.fstat(self.inputs["archive_fd"]).st_ino)
            self.assertEqual(os.fstat(handoff.fd).st_ino, observed[1])
            self.assertGreaterEqual(handoff.fd, 3)
        with self.assertRaises(OSError):
            os.fstat(handoff.fd)
        self.assertTrue(stat.S_ISREG(os.fstat(self.inputs["archive_fd"]).st_mode))
        self.assertEqual(self.calls, ["manifest", "archive"])

    def test_consumer_exceptions_are_not_signer_refusals_and_close_the_loan(self):
        class ConsumerError(Exception):
            pass
        with self.assertRaises(ConsumerError):
            with self.request() as handoff:
                raise ConsumerError()
        with self.assertRaises(OSError):
            os.fstat(handoff.fd)

    def test_refuses_wrong_signature_facts_and_never_downgrades(self):
        alterations = (
            {"purpose": "archive"}, {"message": self.review.archive}, {"signature": self.review.archive_signature},
            {"primary_fingerprint": "e0" * 20}, {"signing_fingerprint": "e0" * 20},
            {"policy_epoch": self.review.policy_epoch - 1}, {"verification_epoch": self.review.verification_epoch - 1},
        )
        for update in alterations:
            with self.subTest(update=update):
                self.calls.clear()
                def wrong(*args, **kwargs):
                    return replace(self.exact_mock(*args, **kwargs), **update)
                self.refuses(verify=wrong)
                self.assertEqual(self.calls, ["manifest"])
        def accepts_manifest_only(*args, **kwargs):
            fact = self.exact_mock(*args, **kwargs)
            return fact if fact.purpose == "manifest" else True
        self.refuses(verify=accepts_manifest_only)
        self.assertEqual(self.calls[-2:], ["manifest", "archive"])

        def wrong_archive_evidence(*args, **kwargs):
            fact = self.exact_mock(*args, **kwargs)
            return replace(fact, signature=self.review.manifest_signature) if fact.purpose == "archive" else fact
        self.refuses(verify=wrong_archive_evidence)
        self.assertEqual(self.calls[-2:], ["manifest", "archive"])

    def test_pinned_manifest_row_not_replaced_by_another_target_or_url(self):
        for overrides in (
            {"date": "2026-11-12"}, {"version": "1.100.0"}, {"commit": "dc" * 20},
            {"target": "aarch64-unknown-linux-gnu"}, {"url": h.ARCHIVE_URL + "?mirror=1"},
            {"digest": "0a" * 32}, {"available": "false"}, {"available": "1"},
        ):
            with self.subTest(overrides=overrides):
                self.install(manifest_bytes=manifest(**overrides))
                self.calls.clear()
                self.refuses()
                self.assertEqual(self.calls, ["manifest"])

    def test_duplicate_toml_key_refused_even_if_other_pins_and_mock_signature_match(self):
        self.install(manifest_bytes=manifest() + b'available = true\n')
        self.refuses()
        self.assertEqual(self.calls, ["manifest"])

    def test_measures_all_four_complete_fds_before_calling_signer(self):
        for slot, data in (("archive_fd", ARTIFACT[:-1] + b"?"),
                           ("manifest_fd", manifest()[:-1] + b"?"),
                           ("manifest_signature_fd", MANIFEST_SIGNATURE[:-1] + b"?"),
                           ("archive_signature_fd", ARCHIVE_SIGNATURE[:-1] + b"?")):
            with self.subTest(slot=slot):
                verify = Mock()
                self.refuses(verify=verify, **{slot: self._sealed(data)[0]})
                verify.assert_not_called()

    def test_writable_extra_alias_and_unsealed_inputs_refuse_before_signing(self):
        ro, rw = self._sealed(ARTIFACT)
        verify = Mock()
        self.refuses(verify=verify, archive_fd=rw)
        self.refuses(verify=verify, archive_fd=self._sealed(ARTIFACT, seals=h.F_SEAL_SEAL)[0])
        with tempfile.NamedTemporaryFile() as temp:
            temp.write(ARTIFACT)
            temp.flush()
            os.chmod(temp.name, 0o444)
            fs = os.open(temp.name, os.O_RDONLY)
            try:
                self.refuses(verify=verify, archive_fd=fs)
            finally:
                os.close(fs)
        duplicate = os.dup(self.inputs["manifest_signature_fd"])
        try:
            review = replace(self.review, archive_signature=self.review.manifest_signature)
            self.refuses(verify=verify, archive_signature_fd=duplicate, review=review)
        finally:
            os.close(duplicate)
        self.assertEqual(os.pread(ro, 6, 0), h.XZ)
        verify.assert_not_called()

    def test_verifier_errors_are_refusals_without_output_content(self):
        def crash(*_args, **_kwargs):
            raise RuntimeError("private verifier diagnostics should not escape")
        with self.assertRaisesRegex(h.HandoffRefused, "^fixed Rust release handoff refused$"):
            with self.request(verify=crash):
                self.fail("invalid verifier succeeded")

    def test_refuses_expired_future_and_missing_review_without_calling_verifier(self):
        verify = Mock()
        for review, now in (
            (None, NOW), (replace(self.review, verification_epoch=NOW + 1), NOW),
            (replace(self.review, policy_epoch=NOW + 1), NOW), (self.review, NOW + 40),
            (replace(self.review, source_commit="0" * 40), NOW),
            (replace(self.review, primary_fingerprint="0" * 40), NOW),
            (replace(self.review, manifest=replace(self.review.manifest, size=True)), NOW),
        ):
            with self.subTest(review=review, now=now):
                self.refuses(review=review, now_epoch=now, verify=verify)
        verify.assert_not_called()

    def test_expired_combined_deadline_during_signature_never_yields(self):
        def slow(*args, **kwargs):
            fact = self.exact_mock(*args, **kwargs)
            clock.return_value = 200
            return fact
        with patch.object(h.time, "monotonic", return_value=100) as clock:
            self.refuses(verify=slow)
        self.assertEqual(self.calls, ["manifest"])

    def test_wrong_archive_framing_refused_after_manifest_even_with_matching_pin(self):
        archive_bytes = b"\x00" + ARTIFACT[1:]
        self.install(manifest_bytes=manifest(digest=measured(archive_bytes).sha256),
                     archive_bytes=archive_bytes)
        self.refuses()
        self.assertEqual(self.calls, ["manifest"])


if __name__ == "__main__":
    unittest.main()
