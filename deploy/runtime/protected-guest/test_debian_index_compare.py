from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from debian_index_compare import (
    MAX_INDEX_ROWS, AuthenticatedSuiteIndex, MatchedPackageInput, PackagesRow, match_package_inputs,
)
from debian_input_lock import BytePin
from test_debian_input_lock import fixture, parse


def authenticated_fixtures():
    """Independently specified synthetic adapter output, not Debian-signed."""
    utc = timezone.utc
    index = BytePin("3" * 64, 30)

    def suite(archive, codename, expiry, row):
        return AuthenticatedSuiteIndex(
            archive, datetime(2031, 1, 2, tzinfo=utc), codename, datetime(2031, 1, 1, tzinfo=utc),
            expiry, BytePin("1" * 64, 10), BytePin("2" * 64, 20), ("A" * 40, "B" * 40),
            "main/binary-amd64/Packages.xz", index, index, (row,),
        )

    return (
        suite("debian", "trixie", None, PackagesRow(
            "dummy-ca", "1.1", "all", None, "pool/main/d/dummy-ca/dummy-ca_1.1_all.deb", BytePin("4" * 64, 40),
        )),
        suite("debian", "trixie-updates", datetime(2031, 1, 7, tzinfo=utc), PackagesRow(
            "libworker1", "2:1.0-1+b1", "amd64", "libworker (2:1.0-1)",
            "pool/main/libw/libworker/libworker1_1.0-1+b1_amd64.deb", BytePin("4" * 64, 40),
        )),
        suite("debian-security", "trixie-security", datetime(2031, 1, 5, tzinfo=utc), PackagesRow(
            "worker-lib", "1.0-2~deb13u1", "amd64", "worker-tools",
            "pool/updates/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.deb", BytePin("4" * 64, 40),
        )),
    )


class DebianIndexCompareTest(unittest.TestCase):
    def setUp(self):
        self.lock = parse(fixture())
        self.evidence = authenticated_fixtures()
        self.base, self.updates, self.security = self.evidence

    def match(self, evidence=None):
        return match_package_inputs(self.lock, self.evidence if evidence is None else evidence)

    def test_exact_source_and_binary_match_is_order_independent_and_not_eligibility(self):
        found = self.match()
        self.assertEqual(found, self.match(self.evidence[::-1]))
        self.assertEqual(tuple(item.package for item in found), self.lock.packages)
        self.assertTrue(all(type(item) is MatchedPackageInput for item in found))
        self.assertEqual(found[0].package.architecture, "all")
        self.assertEqual(found[1].package.source_version, "2:1.0-1")
        self.assertEqual(found[2].archive, "debian-security")
        self.assertEqual(found[2].snapshot, self.lock.snapshot)
        self.assertEqual(found[2].index_path, self.security.index_path)
        self.assertEqual(found[2].index, self.security.compressed_index)
        self.assertFalse(hasattr(found[2], "production_eligible"))
        self.assertFalse(hasattr(found[2], "payload_bytes_verified"))

    def test_only_the_exact_typed_evidence_boundary_is_accepted(self):
        untyped = {"verified": True, "codename": self.base.codename, "rows": self.base.rows}
        rejected = (
            (untyped, self.updates, self.security),
            (self.lock.suites[0], self.updates, self.security),
            list(self.evidence),
            self.evidence[:2],
            (*self.evidence, self.base),
            (self.base, self.base, self.security),
            (replace(self.base, codename="stable"), self.updates, self.security),
        )
        for value in rejected:
            with self.subTest(value=type(value)), self.assertRaises(ValueError):
                self.match(value)
        with self.assertRaisesRegex(ValueError, "decoded Debian input lock"):
            match_package_inputs(fixture(), self.evidence)

    def test_refuses_archive_snapshot_release_and_keyring_drift(self):
        changes = (
            ("archive", "debian", "archive/snapshot/codename"),
            ("snapshot", self.lock.snapshot + timedelta(seconds=1), "archive/snapshot/codename"),
            ("snapshot", self.lock.snapshot.replace(tzinfo=None), "archive/snapshot/codename"),
            ("release_date", self.security.release_date + timedelta(seconds=1), "Release dates"),
            ("valid_until", None, "Release dates"),
            ("valid_until", self.security.valid_until + timedelta(seconds=1), "Release dates"),
            ("inrelease", replace(self.security.inrelease, size=self.security.inrelease.size + 1), "InRelease"),
            ("keyring", replace(self.security.keyring, sha256="f" * 64), "keyring"),
        )
        for field, value, error in changes:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, error):
                self.match((self.base, self.updates, replace(self.security, **{field: value})))

    def test_requires_all_expected_primary_signers(self):
        a, b = self.base.verified_signer_fingerprints
        for verified in ((), (a,), (a, a, b), (a, b, "0" * 40), (a, b, "C" * 16), [a, b]):
            with self.subTest(verified=verified), self.assertRaisesRegex(ValueError, "verified signers"):
                self.match((replace(self.base, verified_signer_fingerprints=verified), self.updates, self.security))
        # These fixture extras stand for actually verified and independently authorized signers.
        more = replace(self.base, verified_signer_fingerprints=("C" * 40, b, a))
        self.assertEqual(self.match((more, self.updates, self.security)), self.match())

    def test_requires_signed_and_measured_exact_index_size_hash_and_path(self):
        other = replace(self.base.signed_index, sha256="f" * 64)
        for changes, error in (
            ({"index_path": "main/binary-amd64/Packages.gz"}, "Packages declaration"),
            ({"signed_index": other, "compressed_index": other}, "Packages declaration"),
            ({"signed_index": replace(self.base.signed_index, size=self.base.signed_index.size + 1)},
             "Packages declaration"),
            ({"compressed_index": other}, "compressed Packages pin"),
            ({"compressed_index": replace(self.base.compressed_index, size=self.base.compressed_index.size + 1)},
             "compressed Packages pin"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, error):
                self.match((replace(self.base, **changes), self.updates, self.security))

    def test_scope_and_binary_identity_do_not_fall_back(self):
        original = self.base.rows[0]
        for changed_row in (
            replace(original, name="other-package"),
            replace(original, version="1.2"),
            replace(original, architecture="amd64"),
        ):
            with self.subTest(row=changed_row), self.assertRaisesRegex(ValueError, "missing authenticated Packages stanza"):
                self.match((replace(self.base, rows=(changed_row,)), self.updates, self.security))
        misplaced = replace(self.updates, rows=(*self.updates.rows, original))
        with self.assertRaisesRegex(ValueError, "missing authenticated Packages stanza: trixie/dummy-ca"):
            self.match((replace(self.base, rows=()), misplaced, self.security))
        # Other authenticated candidates in those suites are not the pinned binary.
        self.assertEqual(
            self.match((replace(self.base, rows=(replace(original, version="9.9"), original)), misplaced, self.security)),
            self.match(),
        )

    def test_unused_suite_is_still_authenticated_but_needs_no_selected_rows(self):
        doc = fixture()
        doc["packages"] = doc["packages"][1:]
        only_updates_and_security = parse(doc)
        base = replace(self.base, rows=())
        self.assertEqual(
            tuple(p.package for p in match_package_inputs(only_updates_and_security, (base, self.updates, self.security))),
            only_updates_and_security.packages,
        )
        with self.assertRaisesRegex(ValueError, "exact authenticated suite evidence"):
            match_package_inputs(only_updates_and_security, (self.updates, self.security))
        with self.assertRaisesRegex(ValueError, "authenticated InRelease pin mismatch"):
            stale_base = replace(base, inrelease=replace(base.inrelease, size=base.inrelease.size + 1))
            match_package_inputs(only_updates_and_security, (stale_base, self.updates, self.security))

    def test_duplicate_identical_or_conflicting_selected_rows_are_ambiguous(self):
        actual = self.security.rows[0]
        for extra in (actual, replace(actual, filename="different.deb"), replace(actual, source="different")):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "ambiguous authenticated Packages stanza"):
                self.match((self.base, self.updates, replace(self.security, rows=(actual, extra))))

    def test_refuses_different_normalized_source_filename_or_payload_pin(self):
        actual = self.updates.rows[0]
        for field, value, error in (
            ("source", None, "Source mismatch"),
            ("source", "libworker", "Source mismatch"),
            ("source", "libworker (2:1.0-2)", "Source mismatch"),
            ("source", "different (2:1.0-1)", "Source mismatch"),
            ("source", "libworker (2:1.0-1) other", "invalid Packages Source"),
            ("source", "", "invalid Packages Source"),
            ("source", "libworker\n(2:1.0-1)", "invalid Packages Source"),
            ("filename", "../" + actual.filename, "Filename mismatch"),
            ("filename", actual.filename + "?alternate", "Filename mismatch"),
            ("payload", replace(actual.payload, sha256="f" * 64), "payload pin mismatch"),
            ("payload", replace(actual.payload, size=actual.payload.size + 1), "payload pin mismatch"),
        ):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, error):
                patched = replace(self.updates, rows=(replace(actual, **{field: value}),))
                self.match((self.base, patched, self.security))

    def test_rejects_boolean_size_even_if_equal_to_one_and_bounds_stanzas(self):
        doc = fixture()
        doc["packages"][0]["size"] = 1
        small = parse(doc)
        base, *rest = self.evidence
        forged = replace(base.rows[0], payload=BytePin(base.rows[0].payload.sha256, True))
        with self.assertRaisesRegex(ValueError, "payload pin mismatch"):
            match_package_inputs(small, (replace(base, rows=(forged,)), *rest))

        actual = self.base.rows[0]
        for rows, error in (
            ([actual], "invalid Packages rows"),
            ((actual,) * (MAX_INDEX_ROWS + 1), "invalid Packages rows"),
            (({"Package": actual.name},), "invalid Packages stanza"),
            ((replace(actual, version=[]),), "invalid Packages stanza identity"),
            ((replace(actual, architecture="arm64"),), "invalid Packages stanza identity"),
        ):
            with self.subTest(kind=type(rows), count=len(rows)), self.assertRaisesRegex(ValueError, error):
                self.match((replace(self.base, rows=rows), self.updates, self.security))


if __name__ == "__main__":
    unittest.main()
