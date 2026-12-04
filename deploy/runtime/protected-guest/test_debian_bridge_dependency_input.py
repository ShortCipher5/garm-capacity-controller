import hashlib
import json
import lzma
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest import TestCase, mock

import debian_bridge_dependency_input as bridge
import debian_suite_evidence as evidence
from debian_input_lock import BytePin
from test_debian_input_lock import fixture, package


CLOCK = datetime(2031, 1, 2, 0, 5, tzinfo=timezone.utc)
AGE = timedelta(days=2)
FINGERPRINTS = ("A" * 40, "B" * 40)
PATH = b"main/binary-amd64/Packages.xz"
VERSION = "2.91-1+deb13u2"
MAIN_FILENAME = f"pool/main/d/dnsmasq/dnsmasq-base_{VERSION}_amd64.deb"
SECURITY_FILENAME = f"pool/updates/main/d/dnsmasq/dnsmasq-base_{VERSION}_amd64.deb"


def stanza(name, version, arch, source, filename):
    field = f"Source: {source}\n" if source else ""
    return (
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n{field}"
        f"Filename: {filename}\nSize: 40\nSHA256: " + "4" * 64 + "\n\n"
    ).encode()


ROOT_ROW = stanza("dnsmasq-base", VERSION, "amd64", "dnsmasq", MAIN_FILENAME)
SECURITY_ROOT_ROW = stanza("dnsmasq-base", VERSION, "amd64", "dnsmasq", SECURITY_FILENAME)
EXTRA_ROW = stanza("dummy-ca", "1.1", "all", None, "pool/main/d/dummy-ca/dummy-ca_1.1_all.deb")
SERVICE_ROW = stanza("dnsmasq", VERSION, "amd64", "dnsmasq", f"pool/main/d/dnsmasq/dnsmasq_{VERSION}_amd64.deb")
ROOT_LOCK = package("dnsmasq-base", VERSION, "amd64", "dnsmasq", VERSION, "trixie", MAIN_FILENAME)
SECURITY_ROOT_LOCK = package("dnsmasq-base", VERSION, "amd64", "dnsmasq", VERSION,
                             "trixie-security", SECURITY_FILENAME)


def pin(raw):
    return {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}


def setup(*, locked=(ROOT_LOCK,), root_row=ROOT_ROW):
    """Construct cooled fake cleartext bindings; the lookup table is the trust stub."""
    doc = fixture()
    doc["packages"] = list(locked)
    root_suite = locked[0]["suite"] if locked else "trixie"
    suite_rows = tuple(
        root_row + EXTRA_ROW if suite["name"] == root_suite else EXTRA_ROW
        for suite in doc["suites"]
    )
    approved, inputs, signed_cleartexts, suite_pins = [], [], {}, {}
    for i, suite in enumerate(doc["suites"]):
        cool_index = lzma.compress(suite_rows[i])
        archive_digest = pin(cool_index)
        codename = suite["name"]
        security = "updates/" if codename == "trixie-security" else ""
        dates = ["", "Valid-Until: Tue, 7 Jan 2031 00:00:00 UTC\n",
                 "Valid-Until: Sun, 5 Jan 2031 00:00:00 UTC\n"]
        release = (
            f"Origin: Debian\nLabel: Debian\nSuite: stable\nCodename: {codename}\n"
            f"Date: Wed, 1 Jan 2031 00:00:00 UTC\n{dates[i]}"
            f"Architectures: all amd64 arm64\nComponents: {security}main {security}contrib\n"
            f"SHA256:\n {archive_digest['sha256']} {archive_digest['size']} {PATH.decode()}\n"
        ).encode()
        outer = b"synthetic signed object #" + str(i).encode()
        key = b"synthetic independently selected public keyring #" + str(i).encode()
        effective = f"fixture-effective-{codename}"
        suite["inrelease"] = pin(outer)
        suite["keyring"] = pin(key)
        suite["packages_index"] = {"path": PATH.decode(), **archive_digest}
        approved.append(evidence.ReviewedSuite(codename, suite["archive"],
                                               datetime(2031, 1, 2, tzinfo=timezone.utc),
                                               effective, BytePin(**pin(key)), FINGERPRINTS))
        inputs.append(evidence.CooledSuite(codename, effective, outer, key, cool_index))
        signed_cleartexts[outer, key] = release
        suite_pins[codename] = (pin(outer), archive_digest)
    raw = json.dumps(doc, separators=(",", ":")).encode()

    def trusted_stub(message, keyring, window):
        if (message, keyring) not in signed_cleartexts:
            raise ValueError("synthetic trusted verifier refused unknown bytes")
        if window.reference_time != CLOCK:
            raise ValueError("synthetic trusted verifier refused wrong clock")
        return evidence.VerifiedCleartext(signed_cleartexts[message, keyring], FINGERPRINTS)

    args = {
        "lock_bytes": raw, "expected_lock_sha256": hashlib.sha256(raw).hexdigest(),
        "reviewed": tuple(approved), "inputs": tuple(inputs), "reference_time": CLOCK,
        "max_snapshot_age": AGE, "verifier": mock.Mock(side_effect=trusted_stub),
    }
    return args, suite_pins


def expected_document(suite_pins, *, suite="trixie", filename=MAIN_FILENAME, valid_until=None):
    inrelease, index = suite_pins[suite]
    return json.dumps({
        "architecture": "amd64",
        "packages": [{
            "architecture": "amd64", "filename": filename, "index_sha256": index["sha256"],
            "name": "dnsmasq-base", "release_sha256": inrelease["sha256"], "sha256": "4" * 64,
            "size": 40, "suite": suite, "version": VERSION,
        }],
        "reference_time": "2031-01-02T00:05:00Z", "release_date": "2031-01-01T00:00:00Z",
        "schema": bridge.SCHEMA, "snapshot": "2031-01-02T00:00:00Z", "valid_until": valid_until,
        "verified_signer_fingerprints": list(FINGERPRINTS),
    }, separators=(",", ":"), sort_keys=True).encode("ascii")


class BridgeDependencyInputTest(TestCase):
    def test_selection_binds_exact_row_to_authenticated_metadata(self):
        args, suite_pins = setup()
        selected = bridge.select_bridge_dependency_input(**args)
        self.assertEqual(args["verifier"].call_count, 3)
        package = selected.package
        self.assertEqual(
            (package.name, package.version, package.architecture, package.filename),
            ("dnsmasq-base", VERSION, "amd64", MAIN_FILENAME),
        )
        self.assertEqual((package.payload.sha256, package.payload.size), ("4" * 64, 40))
        self.assertEqual(package.suite, "trixie")
        self.assertEqual(selected.architecture, "amd64")
        self.assertEqual(selected.valid_until, None)
        self.assertEqual(selected.verified_signer_fingerprints, FINGERPRINTS)
        self.assertEqual(selected.document(), expected_document(suite_pins))

    def test_security_suite_selection_carries_that_suite_expiry(self):
        args, suite_pins = setup(locked=(SECURITY_ROOT_LOCK,), root_row=SECURITY_ROOT_ROW)
        selected = bridge.select_bridge_dependency_input(**args)
        self.assertEqual(selected.package.suite, "trixie-security")
        self.assertEqual(selected.valid_until, datetime(2031, 1, 5, tzinfo=timezone.utc))
        self.assertEqual(selected.document(), expected_document(
            suite_pins, suite="trixie-security", filename=SECURITY_FILENAME,
            valid_until="2031-01-05T00:00:00Z"))

    def test_unavailable_or_failing_verifier_leaves_selection_blocked(self):
        args, _ = setup()
        for verifier in (
            None,
            mock.Mock(side_effect=ValueError("no approved adapter")),
            mock.Mock(return_value=b"not authenticated cleartext"),
            mock.Mock(return_value=evidence.VerifiedCleartext(b"Origin: Debian\n", FINGERPRINTS)),
        ):
            with self.subTest(verifier=verifier), self.assertRaises(ValueError):
                bridge.select_bridge_dependency_input(**{**args, "verifier": verifier})

    def test_unpinned_tampered_or_expired_inputs_are_refused(self):
        args, _ = setup()
        base, *other = args["inputs"]
        tampered = replace(base, inrelease=bytes([base.inrelease[0] ^ 1]) + base.inrelease[1:])
        for override in (
            {"expected_lock_sha256": "0" * 64},
            {"inputs": (tampered, *other)},
            {"reference_time": datetime(2031, 1, 5, tzinfo=timezone.utc)},
            {"reference_time": CLOCK.replace(tzinfo=None)},
            {"max_snapshot_age": timedelta(seconds=5)},
        ):
            with self.subTest(override=tuple(override)), self.assertRaises(ValueError):
                bridge.select_bridge_dependency_input(**{**args, **override})

    def test_lock_must_be_exactly_the_native_bridge_root(self):
        extra = package("dummy-ca", "1.1", "all", "dummy-ca", "1.1", "trixie",
                        "pool/main/d/dummy-ca/dummy-ca_1.1_all.deb")
        service = package("dnsmasq", VERSION, "amd64", "dnsmasq", VERSION, "trixie",
                          f"pool/main/d/dnsmasq/dnsmasq_{VERSION}_amd64.deb")
        for locked, root_row in (
            ((ROOT_LOCK, extra), ROOT_ROW),
            ((extra,), ROOT_ROW),
            ((service,), SERVICE_ROW),
            ((), ROOT_ROW),
        ):
            args, _ = setup(locked=locked, root_row=root_row)
            with self.subTest(locked=[p["name"] for p in locked]), self.assertRaises(ValueError):
                bridge.select_bridge_dependency_input(**args)


if __name__ == "__main__":
    import unittest

    unittest.main()
