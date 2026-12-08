"""Synthetic no-image, no-appliance fixtures for the prepared helper v2 contract."""
from contextlib import contextmanager
from pathlib import Path
import re
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

import inspect_prepared_image as v2


class Guest:
    def __init__(self, root, esp):
        self.root = root
        self.esp = esp
        self.root_current = None
        self.calls = []
        self.attributes = {}
        self.owner = {}
        self.inodes = {}
        self.links = {}
        self.extra_mode = {}
        self.esp_facts = {"/EFI/BOOT/BOOTX64.EFI": valid_efi()}

    def list_devices(self):
        return ["/dev/sda"]

    def part_get_parttype(self, path):
        assert path == "/dev/sda"
        return "gpt"

    def list_partitions(self):
        return ["/dev/sda1", "/dev/sda2"]

    def part_get_gpt_type(self, _, part):
        return v2.V1.ESP if part == 1 else v2.V1.ROOT

    def vfs_type(self, device):
        return "vfat" if device == "/dev/sda1" else "ext4"

    def tune2fs_l(self, _):
        assert self.root_current is None
        return [("Filesystem state", "clean"), ("Journal inode", "8"),
                ("Filesystem features", "has_journal extent metadata_csum")]

    def blockdev_getsize64(self, device):
        assert device == "/dev/sda1"
        return 512

    def checksum_device(self, algo, device):
        assert algo == "sha256" and device == "/dev/sda1" and self.root_current is None
        return self.esp

    def mount_ro(self, device, destination):
        assert device == "/dev/sda1" and destination == "/" and self.root_current is None
        self.root_current = self.esp_facts
        self.calls.append("ro:esp")

    def mount_options(self, opts, device, destination):
        assert opts == "ro,noload" and device == "/dev/sda2" and destination == "/" and self.root_current is None
        self.root_current = self.root
        self.calls.append("ro,noload:root")

    def umount_all(self):
        self.root_current = None

    def ls(self, directory):
        assert self.root_current is not None
        prefix = directory.rstrip("/") + "/"
        return sorted({p[len(prefix):].split("/", 1)[0] for p in self.root_current if p.startswith(prefix) and p != directory})

    def lstatns(self, path):
        datum = self.root_current.get(path)
        exists_as_dir = bool(self.ls(path)) or path in self.root_current or path == "/"
        if type(datum) is bytes:
            mode, size = stat.S_IFREG | 0o644, len(datum)
        elif type(datum) is str:
            mode, size = stat.S_IFLNK | 0o777, len(datum.encode("utf-8"))
        elif type(datum) is int:
            mode, size = datum, 0
        elif exists_as_dir:
            mode, size = stat.S_IFDIR | 0o755, 0
        else:
            raise FileNotFoundError(path)
        uid, gid = self.owner.get(path, (0, 0))
        return {"st_mode": self.extra_mode.get(path, mode), "st_dev": 3,
                "st_ino": self.inodes.get(path, int(v2.hash_bytes(path.encode())[:12], 16)),
                "st_uid": uid, "st_gid": gid, "st_nlink": self.links.get(path, 2 if stat.S_ISDIR(mode) else 1),
                "st_size": size}

    def lgetxattrs(self, path):
        return self.attributes.get(path, [])

    def pread(self, path, count, offset):
        return self.root_current[path][offset:offset + count]

    def readlink(self, path):
        assert type(self.root_current[path]) is str
        return self.root_current[path]

    def filesize(self, path):
        return len(self.root_current[path])


def valid_efi():
    data = bytearray(512)
    data[:2] = b"MZ"
    data[0x3c:0x40] = (64).to_bytes(4, "little")
    data[64:68] = b"PE\0\0"
    data[68:70] = (0x8664).to_bytes(2, "little")
    data[84:86] = (112).to_bytes(2, "little")
    data[88:90] = (0x20B).to_bytes(2, "little")
    data[156:158] = (10).to_bytes(2, "little")
    return bytes(data)


HELPER = b"synthetic helper bytes; never executed"


def pair():
    packages = {}
    root = {
        "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\n",
        "/etc/group": b"root:x:0:\n",
        "/etc/machine-id": b"",
        "/etc/systemd/system": None,
        "/usr/lib/systemd/system": None,
        "/etc/ssh/sshd_config": b"# unchanged synthetic file\n",
        "/usr/lib/os-release": b"ID=debian\nVERSION_CODENAME=trixie\n",
        "/usr/local/libexec": None,
        "/var/lib/dpkg/updates": None,
        "/var/lib/dpkg/triggers/Unincorp": b"",
        "/usr/share/doc/synthetic": b"unchanged arbitrary file",
        "/bin": "usr/bin",
        "/usr/bin/bash": b"synthetic executable",
    }
    for pkg in v2.V1.PACKAGE_NAMES:
        row = {"architecture": "amd64", "version": "6.0.4-2" if pkg.startswith("incus") else "2.91-1",
               "deb_sha256": "1" * 64, "inrelease_sha256": "2" * 64, "packages_index_sha256": "3" * 64}
        if pkg in v2.V1.PAYLOADS:
            contents = ("binary: " + pkg).encode("ascii")
            root[v2.V1.PAYLOADS[pkg]] = contents
            row["payload_sha256"] = v2.hash_bytes(contents)
        packages[pkg] = row
    root["/var/lib/dpkg/status"] = "".join(
        f"Package: {package}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {row['version']}\n\n"
        for package, row in packages.items()).encode("ascii")
    before, after = Guest(dict(root), "4" * 64), Guest(dict(root, **{v2.HELPER: HELPER}), "4" * 64)
    after.extra_mode[v2.HELPER] = stat.S_IFREG | 0o500
    return before, after, packages


def fixture_delta(before, after, packages):
    time_end = time.monotonic() + 2
    with patch.object(v2, "HELPER_SHA", v2.hash_bytes(HELPER)), patch.object(v2, "HELPER_BYTES", len(HELPER)):
        b, besp = v2.scan_filesystems(before, packages, False, time_end)
        a, aesp = v2.scan_filesystems(after, packages, True, time_end)
        v2.check_exact_delta(b, a, besp, aesp)
    return b, a


class ExactDelta(unittest.TestCase):
    def test_only_one_fixed_fixture_file_and_no_alias(self):
        before, after, packages = pair()
        b, a = fixture_delta(before, after, packages)
        self.assertEqual(set(a) - set(b), {v2.HELPER})
        self.assertEqual(before.calls, ["ro:esp", "ro,noload:root"])
        self.assertEqual(after.calls, before.calls)
        self.assertIsNone(after.root_current)
        self.assertNotEqual(b["/bin"][0], stat.S_IFDIR)

    def test_named_and_unnamed_side_effects_refused(self):
        for alteration in (
            lambda b, a: a.root.update({v2.HELPER: b"wrong helper content"}),
            lambda b, a: a.owner.update({v2.HELPER: (1000, 0)}),
            lambda b, a: a.owner.update({v2.HELPER: (0, 1000)}),
            lambda b, a: a.extra_mode.update({v2.HELPER: stat.S_IFREG | 0o4755}),
            lambda b, a: a.extra_mode.update({"/usr/local": stat.S_IFDIR | 0o775}),
            lambda b, a: a.root.update({"/usr/local/libexec": "/elsewhere"}),
            lambda b, a: a.attributes.update({v2.HELPER: [{"attrname": "security.capability", "attrval": b"added"}]}),
            lambda b, a: a.attributes.update({"/etc/passwd": [{"attrname": "user.change", "attrval": b"hidden"}]}),
            lambda b, a: a.root.update({"/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\nunrelated:x:1:1:changed:/var:/bin/false\n"}),
            lambda b, a: a.root.update({"/etc/systemd/system/unrelated.service": b"added while disguised"}),
            lambda b, a: a.root.update({"/var/lib/custom/another": b"unnamed new file"}),
            lambda b, a: a.root.update({"/usr/share/doc/synthetic": b"replacement content"}),
            lambda b, a: a.root.update({"/home/run/.ssh/authorized_keys": b"synthetic"}),
            lambda b, a: b.root.update({v2.HELPER: HELPER}),
            lambda b, a: b.root.update({"/tmp/garm_other": b"unexpected GARM base state"}),
            lambda b, a: a.inodes.update({v2.HELPER: a.lstatns("/etc/passwd")["st_ino"]}),
            lambda b, a: a.links.update({v2.HELPER: 2}),
            lambda b, a: setattr(a, "esp", "f" * 64),
        ):
            before, after, packages = pair()
            # Synthetic stat access for any mutation is explicitly local.
            after.root_current = after.root
            alteration(before, after)
            after.root_current = None
            with self.subTest(alteration=alteration), self.assertRaises((v2.Refused, FileNotFoundError)):
                fixture_delta(before, after, packages)

    def test_preexisting_dangling_and_ancestor_aliases_refused(self):
        for links in (
            {"/alias": "/usr/local/libexec"},
            {"/usr/share/alias": "../../usr/local/libexec/garm-prepared-configured-v1"},
            {"/alias": "/usr/share/indirect", "/usr/share/indirect": "/usr/local/libexec"},
            {"/alias": "/"},
        ):
            before, after, packages = pair()
            before.root.update(links)
            after.root.update(links)
            with self.subTest(links=links), self.assertRaisesRegex(v2.Refused, "namespace alias"):
                fixture_delta(before, after, packages)

    def test_runner_principal_present_in_both_images_refused(self):
        before, after, packages = pair()
        for fake in (before, after):
            fake.root["/etc/passwd"] += b"garm-prepared-diagnostic:x:135:135:runner:/nonexistent:/usr/sbin/nologin\n"
        with self.assertRaisesRegex(v2.Refused, "runner principal"):
            fixture_delta(before, after, packages)


class HeldEvidence(unittest.TestCase):
    def test_explicit_version_pins_and_held_inputs(self):
        before, after, packages = pair()
        baseline, image = b"fake-v1-base", b"fake-v2-next"
        bp, ip = v2.hash_bytes(baseline), v2.hash_bytes(image)
        r1 = {
            "schema": v2.V1.BUILD_SCHEMA, "profile": "debian-trixie-amd64-clean-uefi/v1",
            "image_sha256": bp, "image_size": len(baseline), "recipe_sha256": v2.RECIPE_SHA,
            "build_attestation_sha256": "8" * 64, "packages": packages,
        }
        r1raw = v2.canonical(r1) + b"\n"
        r1pin = v2.hash_bytes(r1raw)

        @contextmanager
        def fake_open(path):
            self.assertTrue(re.fullmatch(r"/proc/\d+/fd/\d+", path))
            raw = Path(path).read_bytes()
            self.assertIn(raw, (baseline, image))
            yield before if raw == baseline else after

        with (tempfile.TemporaryDirectory() as d, patch.object(v2, "HELPER_SHA", v2.hash_bytes(HELPER)),
              patch.object(v2, "HELPER_BYTES", len(HELPER))):
            root = Path(d)
            r2 = {"schema": v2.BUILD_SCHEMA, "profile": v2.PROFILE, "image_size": len(image),
                  "image_sha256": ip, "recipe_sha256": v2.RECIPE_SHA, "baseline_image_sha256": bp,
                  "baseline_build_review_sha256": r1pin, "build_attestation_sha256": "9" * 64,
                  "helper_sha256": v2.HELPER_SHA, "helper_manifest_sha256": v2.MANIFEST_SHA}
            r2raw = v2.canonical(r2) + b"\n"
            r2pin = v2.hash_bytes(r2raw)
            for name, content in (("baseline.raw", baseline), ("image.raw", image),
                                  ("baseline-build-review.json", r1raw), ("build-review-v2.json", r2raw)):
                (root / name).write_bytes(content)
            out = v2.emit(root, v2.PROFILE, ip, r2pin, bp, r1pin, fake_open)
            self.assertEqual(out["schema"], v2.SCHEMA)
            self.assertEqual(out["command_authority"], "none")
            self.assertEqual(out["scope"], "offline_image_filesystem_only")
            self.assertEqual(out["filesystem_delta"]["added"], v2.HELPER)
            self.assertNotIn("incus", out)
            with self.assertRaisesRegex(v2.Refused, "explicit v2"):
                v2.emit(root, r1["profile"], ip, r2pin, bp, r1pin, fake_open)
            tampered = v2.canonical(dict(r2, helper_manifest_sha256="f" * 64)) + b"\n"
            (root / "build-review-v2.json").write_bytes(tampered)
            with self.assertRaisesRegex(v2.Refused, "does not bind"):
                v2.emit(root, v2.PROFILE, ip, v2.hash_bytes(tampered), bp, r1pin, fake_open)
            (root / "build-review-v2.json").write_bytes(r2raw)

            @contextmanager
            def mutate(path):
                with fake_open(path) as guest:
                    yield guest
                    if guest is after:
                        (root / "image.raw").write_bytes(b"modified raw")

            with self.assertRaisesRegex(v2.Refused, "held image changed"):
                v2.emit(root, v2.PROFILE, ip, r2pin, bp, r1pin, mutate)
