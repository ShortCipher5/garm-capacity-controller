from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import lzma
from unittest import TestCase, mock

import debian_suite_evidence as evidence
from debian_index_compare import match_package_inputs
from debian_input_lock import BytePin, decode_lock
from test_debian_input_lock import fixture


CLOCK = datetime(2031, 1, 2, 0, 5, tzinfo=timezone.utc)
AGE = timedelta(days=2)
FINGERPRINTS = ("A" * 40, "B" * 40)
PATH = b"main/binary-amd64/Packages.xz"


def pin(raw):
    return {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}


def package_text(name, version, arch, source, filename):
    field = f"Source: {source}\n" if source else ""
    return (
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n{field}"
        f"Filename: {filename}\nSize: 40\nSHA256: " + "4" * 64 +
        "\nDescription: fixture with extra ignored fields\n"
        " extended text with non-ASCII: \u4e8c\nDescription-md5: 1234\n\n"
    ).encode()


ROWS = (
    package_text("dummy-ca", "1.1", "all", None, "pool/main/d/dummy-ca/dummy-ca_1.1_all.deb"),
    package_text("libworker1", "2:1.0-1+b1", "amd64", "libworker (2:1.0-1)",
                 "pool/main/libw/libworker/libworker1_1.0-1+b1_amd64.deb"),
    package_text("worker-lib", "1.0-2~deb13u1", "amd64", "worker-tools",
                 "pool/updates/main/w/worker-tools/worker-lib_1.0-2~deb13u1_amd64.deb"),
)


def setup(*, package_data=ROWS[0], compressor=lzma.compress, alter_release=lambda payload: payload):
    """Construct cooled fake cleartext bindings; lookup table is the trust stub."""
    doc = fixture()
    approved = []
    inputs = []
    signed_cleartexts = {}
    for i, (suite, row) in enumerate(zip(doc["suites"], (package_data, *ROWS[1:]), strict=True)):
        cool_index = compressor(row)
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
        if i == 0:
            release = alter_release(release)
        outer = b"synthetic signed object #" + str(i).encode()
        key = b"synthetic independently selected public keyring #" + str(i).encode()
        snapshot = datetime(2031, 1, 2, tzinfo=timezone.utc)
        effective = f"fixture-effective-{codename}"
        suite["inrelease"] = pin(outer)
        suite["keyring"] = pin(key)
        suite["packages_index"] = {"path": PATH.decode(), **archive_digest}
        approved.append(evidence.ReviewedSuite(codename, suite["archive"], snapshot, effective,
                                               BytePin(**pin(key)), FINGERPRINTS))
        inputs.append(evidence.CooledSuite(codename, effective, outer, key, cool_index))
        signed_cleartexts[outer, key] = release
    raw = json.dumps(doc, separators=(",", ":")).encode()

    def trusted_stub(message, keyring, window):
        if (message, keyring) not in signed_cleartexts:
            raise ValueError("synthetic trusted verifier refused unknown bytes")
        if window.reference_time != CLOCK:
            raise ValueError("synthetic trusted verifier refused wrong clock")
        return evidence.VerifiedCleartext(signed_cleartexts[message, keyring], FINGERPRINTS)

    return {
        "lock_bytes": raw, "expected_lock_sha256": hashlib.sha256(raw).hexdigest(),
        "reviewed": tuple(approved), "inputs": tuple(inputs), "reference_time": CLOCK,
        "max_snapshot_age": AGE, "verifier": mock.Mock(side_effect=trusted_stub),
    }


class SuiteEvidenceTest(TestCase):
    def test_cooled_bytes_and_verifier_payload_feed_existing_comparator(self):
        args = setup()
        matched = evidence.build_suite_evidence(**args)
        self.assertEqual(tuple(x.codename for x in matched), ("trixie", "trixie-updates", "trixie-security"))
        self.assertEqual(tuple(p.package for p in match_package_inputs(decode_lock(args["lock_bytes"]), matched)),
                         decode_lock(args["lock_bytes"]).packages)
        self.assertEqual(args["verifier"].call_count, 3)
        expected_birth = datetime(2031, 1, 1, tzinfo=timezone.utc)
        expected_end = datetime(2031, 1, 2, tzinfo=timezone.utc)
        for call, src in zip(args["verifier"].call_args_list, args["inputs"], strict=True):
            self.assertEqual(call.args, (src.inrelease, src.keyring,
                                          evidence.SignatureWindow(CLOCK, expected_birth, expected_end)))
        self.assertFalse(hasattr(matched[-1], "production_eligible"))

    def test_tampered_input_is_refused_before_any_verification(self):
        for field in ("inrelease", "keyring", "packages_xz", "effective_snapshot_identity"):
            args = setup()
            base, *other = args["inputs"]
            old = getattr(base, field)
            replacement = (bytes([old[0] ^ 1]) + old[1:]) if isinstance(old, bytes) else "old-archive"
            with self.subTest(field=field), self.assertRaises(ValueError):
                evidence.build_suite_evidence(**{**args, "inputs": (replace(base, **{field: replacement}), *other)})
            args["verifier"].assert_not_called()

    def test_independent_digest_source_signers_and_clock_refuse_early(self):
        args = setup()
        base, *others = args["reviewed"]
        for override in (
            {"expected_lock_sha256": "0" * 64},
            {"lock_bytes": args["lock_bytes"] + b" "},
            {"reviewed": (replace(base, archive="debian-security"), *others)},
            {"reviewed": (replace(base, snapshot=base.snapshot - timedelta(days=1)), *others)},
            {"reviewed": (replace(base, allowed_primary_signers=("A" * 40,)), *others)},
            {"reviewed": (replace(base, keyring=BytePin("5" * 64, base.keyring.size)), *others)},
            {"reviewed": (base, base, *others[1:])},
            {"inputs": args["inputs"][:2]},
            {"reference_time": CLOCK.replace(tzinfo=None)},
            {"reference_time": CLOCK.replace(microsecond=1)},
            {"reference_time": CLOCK - timedelta(days=1)},
            {"reference_time": CLOCK + timedelta(days=3), "max_snapshot_age": timedelta(days=30)},
            {"max_snapshot_age": timedelta(seconds=5)},
            {"verifier": None},
        ):
            with self.subTest(override=tuple(override)), self.assertRaises(ValueError):
                evidence.build_suite_evidence(**{**args, **override})
            args["verifier"].assert_not_called()

    def test_bad_verifier_attestation_or_signer_refused(self):
        args = setup()
        old = args["verifier"]
        auth = old(args["inputs"][0].inrelease, args["inputs"][0].keyring,
                   evidence.SignatureWindow(CLOCK, CLOCK, CLOCK))
        for answer in (
            auth.release_text,
            {"verified": True, "release_text": auth.release_text},
            replace(auth, verified_primary_fingerprints=("A" * 40,)),
            replace(auth, verified_primary_fingerprints=(*FINGERPRINTS, "C" * 40)),
            replace(auth, verified_primary_fingerprints=(*FINGERPRINTS, "A" * 40)),
        ):
            with self.subTest(answer=type(answer)), self.assertRaises(ValueError):
                evidence.build_suite_evidence(**{**args, "verifier": mock.Mock(return_value=answer)})

    def test_authenticated_release_must_bind_exact_suite_and_index(self):
        for mutation in (
            lambda t: t.replace(b"Codename: trixie", b"Codename: stable"),
            lambda t: t.replace(b"Origin: Debian", b"Origin: Different"),
            lambda t: t.replace(b"Architectures: all amd64 arm64", b"Architectures: all arm64"),
            lambda t: t.replace(b"Components: main contrib", b"Components: contrib"),
            lambda t: t.replace(b"Wed, 1 Jan", b"Tue, 1 Jan"),
            lambda t: t.replace(b"Wed, 1 Jan", b"Thu, 2 Jan"),
            lambda t: t.replace(b"Codename: trixie", b"Codename: trixie\nCODENAME: trixie"),
            lambda t: t + t.split(b"SHA256:\n")[1],
            lambda t: t.replace(PATH, b"main/binary-amd64/Packages.gz"),
            lambda t: t.replace(PATH, b"main/../Packages.xz"),
            lambda t: t[:t.index(b"SHA256:")] + b"SHA256:\n " + b"f" * 64 + b" 100 " + PATH + b"\n",
            lambda t: t + b"\nOrigin: Debian\n",
            lambda t: t.replace(b"Suite: stable\n", b"Suite: stable\n Suite: second-value\n")
            .replace(b"Codename: trixie\n", b"Codename: trixie\n following folded codename\n"),
        ):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                evidence.build_suite_evidence(**setup(alter_release=mutation))

    def test_authenticated_index_parse_refusals_are_not_just_digest_failures(self):
        for raw in (
            ROWS[0].replace(b"Package:", b"Package: ignored\npAcKaGe:"),
            ROWS[0].replace(b"Architecture: all\n", b""),
            ROWS[0].replace(b"Size: 40", b"Size: -1"),
            ROWS[0].replace(b"Size: 40", b"Size: 40\n  20"),
            ROWS[0].replace(b"SHA256:", b"SHA256: !"),
            ROWS[0] + b" unknown: continuation without previous field\n",
            b"Description: " + b"a" * (evidence.MAX_LINE + 1) + b"\n" + ROWS[0],
            ROWS[0].rstrip(b"\n"),
        ):
            with self.subTest(prefix=raw[:40]), self.assertRaises(ValueError):
                evidence.build_suite_evidence(**setup(package_data=raw))
        for compressor in (
            lambda b: lzma.compress(b)[:-1],
            lambda b: lzma.compress(b) + lzma.compress(b),
            lambda b: b,
        ):
            with self.subTest(compressor=compressor), self.assertRaises(ValueError):
                evidence.build_suite_evidence(**setup(compressor=compressor))
        with mock.patch.object(evidence, "MAX_PACKAGES", len(ROWS[0]) - 1), self.assertRaises(ValueError):
            evidence.build_suite_evidence(**setup())
        with mock.patch.object(evidence, "MAX_XZ_MEMORY", 1), self.assertRaises(ValueError):
            evidence.build_suite_evidence(**setup())

    def test_complete_rows_preserve_duplicate_stanzas_for_comparator(self):
        args = setup(package_data=ROWS[0] + ROWS[0])
        results = evidence.build_suite_evidence(**args)
        self.assertEqual(len(results[0].rows), 2)
        with self.assertRaisesRegex(ValueError, "ambiguous authenticated Packages stanza"):
            match_package_inputs(decode_lock(args["lock_bytes"]), results)

class HeldUncompressedPackagesTest(TestCase):
    def test_signed_decoded_member_reuses_exact_stanza_parser(self):
        uncompressed = pin(ROWS[0])
        declaration = (f" {uncompressed['sha256']} {uncompressed['size']} "
                       "main/binary-amd64/Packages\n").encode()
        args = setup(alter_release=lambda release: release + declaration)
        src = args["inputs"][0]
        lock = decode_lock(args["lock_bytes"])
        proof = args["verifier"](src.inrelease, src.keyring,
                                 evidence.SignatureWindow(CLOCK, lock.suites[0].release_date, lock.snapshot))
        compressed = evidence.build_suite_evidence(**args)[0]
        self.assertEqual(evidence.match_held_uncompressed_packages(
            proof, lock.suites[0], reference_time=CLOCK, data=ROWS[0]), compressed.rows)
        for bad in (b"x" + ROWS[0][1:], ROWS[0] + b"\n", src.packages_xz):
            with self.subTest(length=len(bad)), self.assertRaisesRegex(ValueError, "uncompressed Packages"):
                evidence.match_held_uncompressed_packages(
                    proof, lock.suites[0], reference_time=CLOCK, data=bad)
        for text, message in ((proof.release_text.removesuffix(declaration), "absent"),
                              (proof.release_text + declaration, "duplicate")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                evidence.match_held_uncompressed_packages(
                    replace(proof, release_text=text), lock.suites[0], reference_time=CLOCK, data=ROWS[0])
