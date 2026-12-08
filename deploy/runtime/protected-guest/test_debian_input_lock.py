import json
import unittest
from datetime import datetime, timedelta, timezone

from debian_input_lock import MAX_LOCK_BYTES, MAX_PACKAGES, SCHEMA, assess_declared_timing, decode_lock


def suite(name, archive, valid_until):
    return {
        "name": name,
        "archive": archive,
        "release_date": "2031-01-01T00:00:00Z",
        "valid_until": valid_until,
        "inrelease": {"sha256": "1" * 64, "size": 10},
        "keyring": {"sha256": "2" * 64, "size": 20},
        "required_signer_fingerprints": ["A" * 40, "B" * 40],
        "packages_index": {"path": "main/binary-amd64/Packages.xz", "sha256": "3" * 64, "size": 30},
    }


def package(name, version, arch, source_name, source_version, suite_name, filename):
    return {
        "name": name, "version": version, "architecture": arch, "source_name": source_name,
        "source_version": source_version, "suite": suite_name, "filename": filename,
        "sha256": "4" * 64, "size": 40,
    }


def fixture():
    return {
        "schema": SCHEMA,
        "distribution": "debian",
        "architecture": "amd64",
        "snapshot": "2031-01-02T00:00:00Z",
        "suites": [
            suite("trixie", "debian", None),
            suite("trixie-updates", "debian", "2031-01-07T00:00:00Z"),
            suite("trixie-security", "debian-security", "2031-01-05T00:00:00Z"),
        ],
        "packages": [
            package("dummy-ca", "1.1", "all", "dummy-ca", "1.1", "trixie",
                    "pool/main/d/dummy-ca/dummy-ca_1.1_all.deb"),
            package("libworker1", "2:1.0-1+b1", "amd64", "libworker", "2:1.0-1", "trixie-updates",
                    "pool/main/libw/libworker/libworker1_1.0-1+b1_amd64.deb"),
            package("worker-lib", "1.0-2~deb13u1", "amd64", "worker-tools", "1.0-2~deb13u1",
                    "trixie-security", "pool/updates/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.deb"),
        ],
    }


def parse(value):
    return decode_lock(json.dumps(value).encode())


class DebianInputLockTest(unittest.TestCase):
    def test_types_and_semantics_are_deterministic_not_trust(self):
        document = fixture()
        decoded = parse(document)
        self.assertEqual(decoded, decode_lock(json.dumps(document, sort_keys=True, indent=2).encode()))
        self.assertEqual((decoded.schema, decoded.distribution, decoded.architecture), (SCHEMA, "debian", "amd64"))
        self.assertEqual(decoded.snapshot, datetime(2031, 1, 2, tzinfo=timezone.utc))
        self.assertEqual([s.archive for s in decoded.suites], ["debian", "debian", "debian-security"])
        source = decoded.packages[1]
        self.assertEqual(
            (source.name, source.architecture, source.version, source.source_name, source.source_version),
            ("libworker1", "amd64", "2:1.0-1+b1", "libworker", "2:1.0-1"),
        )
        self.assertEqual(decoded.packages[0].architecture, "all")
        self.assertFalse(hasattr(decoded, "production_eligible"))
        self.assertFalse(hasattr(decoded, "signatures_verified"))
        with self.assertRaises(AttributeError):
            source.filename = "different"

    def test_rejects_non_utf8_duplicate_noninteger_oversize(self):
        raw = json.dumps(fixture()).encode()
        for label, malformed in (
            ("empty", b""),
            ("oversize", b" " * (MAX_LOCK_BYTES + 1)),
            ("BOM", b"\xef\xbb\xbf" + raw),
            ("malformed UTF8", raw + b"\xff"),
            ("trailing JSON", raw + b"null"),
            ("duplicate nested field", raw.replace(b'"size": 10', b'"size": 10, "size": 10', 1)),
            ("same field via escape", raw.replace(b'"size": 10', b'"size": 10, "\\u0073ize": 10', 1)),
            ("float size", raw.replace(b'"size": 10', b'"size": 10.0', 1)),
            ("NaN size", raw.replace(b'"size": 10', b'"size": NaN', 1)),
            ("huge integer", raw.replace(b'"size": 10', b'"size": ' + b"9" * 8192, 1)),
            ("too deep", b"[" * 8_192 + b"0" + b"]" * 8_192),
        ):
            with self.subTest(label=label), self.assertRaises(ValueError):
                decode_lock(malformed)
        with self.assertRaises(ValueError):
            decode_lock(bytearray(raw))

    def test_rejects_unsigned_claims_and_wrong_top_scope(self):
        for key, value in (
            ("schema", "protected-guest-assembly-v1"),
            ("distribution", "ubuntu"),
            ("architecture", "x86_64"),
            ("architecture", "arm64"),
            ("boot_qualified", True),
            ("signatures_verified", True),
            ("production_eligible", True),
            ("freshness", "current"),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                parse({**fixture(), key: value})

    def test_rejects_missing_extra_aliased_or_substituted_suites(self):
        old = fixture()["suites"]
        for replacement in (old[:2], old + old[:1], old[::-1], [old[0], old[0], old[2]],
                            [{**old[0], "name": "stable"}, *old[1:]],
                            [*old[:2], {**old[2], "archive": "debian"}],
                            [{**old[0], "archive": "https://mirror.invalid/debian"}, *old[1:]]):
            with self.subTest(suites=replacement), self.assertRaises(ValueError):
                parse({**fixture(), "suites": replacement})

    def test_rejects_wrong_index_or_non_exact_suite_pins(self):
        for key, value in (
            ("inrelease", {"sha256": "0" * 64, "size": 3}),
            ("keyring", {"sha256": "D" * 64, "size": 3}),
            ("keyring", {"sha256": "a" * 64, "size": True}),
            ("keyring", {"sha256": "a" * 64, "size": 0}),
            ("keyring", {"sha256": "a" * 64, "size": 1 << 63}),
            ("required_signer_fingerprints", []),
            ("required_signer_fingerprints", ["A" * 40, "A" * 40]),
            ("required_signer_fingerprints", ["B" * 40, "A" * 40]),
            ("required_signer_fingerprints", ["a" * 40]),
            ("required_signer_fingerprints", ["A" * 16]),
            ("required_signer_fingerprints", ["0" * 40]),
            ("packages_index", {"sha256": "3" * 64, "size": 30, "path": "main/binary-all/Packages.xz"}),
            ("packages_index", {"sha256": "3" * 64, "size": 30, "path": "main/binary-amd64/Packages.gz"}),
            ("packages_index", {"sha256": "3" * 64, "size": 30, "path": "../Packages.xz"}),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                document = fixture()
                document["suites"][0][key] = value
                parse(document)

    def test_rejects_invalid_or_self_contradictory_release_time(self):
        for idx, key, value in (
            (None, "snapshot", "2031-02-30T00:00:00Z"),
            (None, "snapshot", "2031-01-02T00:00:00+00:00"),
            (None, "snapshot", "2031-01-02T00:00:00.000Z"),
            (0, "release_date", "2031-01-02T00:00:01Z"),
            (1, "valid_until", None),
            (2, "valid_until", "2031-01-02T00:00:00Z"),
            (2, "valid_until", "2031-01-01T23:59:59Z"),
        ):
            with self.subTest(idx=idx, key=key, value=value), self.assertRaises(ValueError):
                document = fixture()
                owner = document if idx is None else document["suites"][idx]
                owner[key] = value
                parse(document)

    def test_exact_lib_source_uses_canonical_dak_pool(self):
        document = fixture()
        canonical = "pool/main/lib/lib/lib-example_1.0_amd64.deb"
        document["packages"] = [package("lib-example", "1.0", "amd64", "lib", "1.0", "trixie", canonical)]
        self.assertEqual(parse(document).packages[0].filename, canonical)
        document["packages"][0]["filename"] = "pool/main/l/lib/lib-example_1.0_amd64.deb"
        with self.assertRaisesRegex(ValueError, "package filename"):
            parse(document)

    def test_rejects_wrong_binary_identity_archive_path_or_byte_pin(self):
        for key, value in (
            ("name", "Worker-lib"),
            ("version", "1.0-2%2f"),
            ("version", "1.0-"),
            ("source_name", "alternate"),
            ("source_version", "unstable"),
            ("architecture", "arm64"),
            ("architecture", "any"),
            ("architecture", "all"),
            ("suite", "trixie"),
            ("suite", "experimental"),
            ("suite", []),
            ("filename", "/pool/updates/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.deb"),
            ("filename", "pool/updates/main/w/worker-tools/../worker-lib_1.0-2~deb13u1_amd64.deb"),
            ("filename", "pool/updates/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.deb?x"),
            ("filename", "pool/updates/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.udeb"),
            ("filename", "pool/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.deb"),
            ("sha256", "G" * 64),
            ("size", True),
            ("size", -1),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                document = fixture()
                document["packages"][-1][key] = value
                parse(document)

    def test_rejects_no_packages_duplicates_disorder_and_unknown_fields(self):
        original = fixture()["packages"]
        for value in (
            [], original * (MAX_PACKAGES // len(original) + 1), [*original, original[2]], original[::-1],
            [{**original[0], "verified": True}, *original[1:]],
            [{k: v for k, v in original[0].items() if k != "source_version"}, *original[1:]],
        ):
            with self.subTest(reason=len(value)), self.assertRaises(ValueError):
                parse({**fixture(), "packages": value})

    def test_declared_timing_uses_external_clock_and_age_independently(self):
        lock = parse(fixture())
        age = timedelta(days=10)

        def at(time, maximum=age):
            return assess_declared_timing(lock, as_of=time, max_snapshot_age=maximum)

        self.assertTrue(at(lock.snapshot).within_declared_window)
        self.assertFalse(hasattr(at(lock.snapshot), "production_eligible"))
        future = at(lock.snapshot - timedelta(seconds=1))
        self.assertTrue(future.snapshot_in_future)
        self.assertFalse(future.within_declared_window)
        expiry = lock.suites[2].valid_until
        self.assertTrue(at(expiry - timedelta(seconds=1)).within_declared_window)
        ended = at(expiry)
        self.assertEqual(ended.expired_suites, ("trixie-security",))
        self.assertFalse(ended.snapshot_too_old)
        aged = at(lock.snapshot + timedelta(days=1, seconds=1), timedelta(days=1))
        self.assertTrue(aged.snapshot_too_old)
        self.assertEqual(aged.expired_suites, ())
        self.assertFalse(aged.within_declared_window)
        self.assertTrue(at(lock.snapshot + timedelta(days=1), timedelta(days=1)).within_declared_window)
        self.assertEqual(at(lock.suites[1].valid_until).expired_suites, ("trixie-updates", "trixie-security"))
        with self.assertRaises(ValueError):
            at(lock.snapshot.replace(tzinfo=None))
        with self.assertRaises(ValueError):
            at(lock.snapshot, timedelta(0))


if __name__ == "__main__":
    unittest.main()
