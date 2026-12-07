"""Synthetic source fixtures. Never import guestfs or open a guest image."""
import hashlib
import inspect_image as scan
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest


def hash_bytes(content):
    return hashlib.sha256(content).hexdigest()


def review(image):
    return {"schema": scan.BUILD_SCHEMA, "image_sha256": hash_bytes(image), "image_size": len(image),
            "recipe_sha256": "a" * 64, "build_attestation_sha256": "b" * 64,
            "profile": "debian-trixie-amd64-clean-uefi/v1",
            "packages": {
                name: {"architecture": "amd64", "version": "6.0.4-2" if name.startswith("incus") else "2.91-1",
                       "deb_sha256": "1" * 64, "inrelease_sha256": "2" * 64,
                       "packages_index_sha256": "3" * 64}
                for name in scan.PACKAGE_NAMES}}


def pe32():
    efi = bytearray(512)
    efi[:2] = b"MZ"
    struct.pack_into("<I", efi, 60, 64)
    efi[64:68] = b"PE\x00\x00"
    struct.pack_into("<H", efi, 68, 0x8664)
    struct.pack_into("<H", efi, 84, 112)
    struct.pack_into("<H", efi, 88, 0x20B)
    struct.pack_into("<H", efi, 156, 10)
    return bytes(efi)


class DummyGuest:
    def __init__(self, proof):
        self.current = None
        self.calls = []
        self.partitions = ["/dev/sda1", "/dev/sda2"]
        self.superblock = [("Filesystem state", "clean"), ("Journal inode", "8"),
                           ("Filesystem features", "has_journal extent metadata_csum")]
        self.efi = {"/EFI/BOOT/BOOTX64.EFI": pe32()}
        rows = proof["packages"]
        self.root = {
            "/usr/lib/os-release": b'ID=debian\nVERSION_CODENAME=trixie\n',
            "/var/lib/dpkg/status": "".join(
                f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\n"
                f"Version: {row['version']}\nDescription: demo\n demo continuation\n\n"
                for name, row in rows.items()).encode(),
            "/var/lib/dpkg/updates": None,
            "/var/lib/dpkg/triggers/Unincorp": b"",
            "/etc/systemd/system": None, "/usr/lib/systemd/system": None,
            "/etc/machine-id": b"",
        }
        for name, path in scan.PAYLOADS.items():
            blob = name.encode() + b" exact bytes from reviewed archive"
            rows[name]["payload_sha256"] = hash_bytes(blob)
            self.root[path] = blob

    def list_devices(self):
        return ["/dev/sda"]

    def part_get_parttype(self, _):
        return "gpt"

    def list_partitions(self):
        return self.partitions

    def part_get_gpt_type(self, _, part):
        return {1: scan.ESP, 2: scan.ROOT}[part]

    def vfs_type(self, part):
        return {"/dev/sda1": "vfat", "/dev/sda2": "ext4"}[part]

    def tune2fs_l(self, device):
        assert device == "/dev/sda2" and self.current is None
        self.calls.append("ext4-superblock-read-only")
        return self.superblock

    def mount_ro(self, device, point):
        assert device == "/dev/sda1" and point == "/" and self.current is None
        self.current = self.efi
        self.calls.append("esp-read-only")

    def mount_options(self, opts, device, point):
        assert opts == "ro,noload" and device == "/dev/sda2" and point == "/" and self.current is None
        self.current = self.root
        self.calls.append("root-read-only-no-replay")

    def umount_all(self):
        self.current = None

    def children(self, path):
        assert self.current is not None
        return {name[len(path):].split("/", 1)[0] for name in self.current if name.startswith(path)}

    def ls(self, path):
        return list(self.children(path.rstrip("/") + "/"))

    def lstatns(self, path):
        if isinstance(self.current.get(path), int):
            return {"st_mode": self.current[path]}
        if isinstance(self.current.get(path), bytes):
            return {"st_mode": stat.S_IFREG | 0o644}
        if path in self.current or self.ls(path):
            return {"st_mode": stat.S_IFDIR | 0o755}
        raise FileNotFoundError(path)

    def filesize(self, path):
        return len(self.current[path])

    def pread(self, path, count, offset):
        return self.current[path][offset:offset + count]


class Inspection(unittest.TestCase):
    def test_success_uses_held_raw_path_and_precise_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            image = b"synthetic raw artifact, never mounted"
            proof = review(image)
            guest = DummyGuest(proof)
            evidence = (json.dumps(proof, sort_keys=True, separators=(",", ":")) + "\n").encode()
            (root / "image.raw").write_bytes(image)
            (root / "build-review.json").write_bytes(evidence)

            def check(path, packages):
                self.assertRegex(path, r"^/proc/\d+/fd/\d+$")
                self.assertEqual(Path(path).read_bytes(), image)
                scan.inspect_filesystems(guest, packages)

            out = scan.emit(root, hash_bytes(image), "a" * 64, hash_bytes(evidence), check)
            self.assertEqual(guest.calls, ["ext4-superblock-read-only", "esp-read-only", "root-read-only-no-replay"])
            self.assertEqual(set(out), set("schema image_sha256 recipe_sha256 packages package_journal incus runner_plane".split()))
            self.assertEqual(out["schema"], scan.SCHEMA)
            self.assertEqual(out["packages"]["incus"]["provenance"], "debian-archive")
            self.assertEqual(out["package_journal"], {"updates": "empty", "triggers": "empty"})
            with self.assertRaises(scan.Refused):
                scan.emit(root, hash_bytes(image), "f" * 64, hash_bytes(evidence), check)
            with self.assertRaises(scan.Refused):
                scan.emit(root, hash_bytes(image), "a" * 64, "4" * 64, check)

            def mutate(_, __):
                (root / "image.raw").write_bytes(b"same pathname, different image")

            with self.assertRaises(scan.Refused):
                scan.emit(root, hash_bytes(image), "a" * 64, hash_bytes(evidence), mutate)

    def test_image_custody_refuses_link(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            other = root / "other"
            other.write_bytes(b"test")
            (root / "image.raw").symlink_to(other)
            with self.assertRaises(OSError):
                scan.emit(root, hash_bytes(b"test"), "a" * 64, "b" * 64)

    def test_wrong_layout_daemon_journal_credentials_payload(self):
        for alteration in (
            lambda g: g.partitions.append("/dev/sda3"),
            lambda g: g.efi.update({"/EFI/BOOT/BOOTX64.EFI": b"invalid"}),
            lambda g: g.root.update({"/var/lib/incus/database/global": b"x"}),
            lambda g: g.root.update({"/var/lib/dpkg/updates/0000": b"x"}),
            lambda g: g.root.update({"/var/lib/dpkg/triggers/Unincorp": b"x"}),
            lambda g: g.root.update({"/etc/machine-id": b"123"}),
            lambda g: g.root.update({"/etc/ssh/ssh_host_ed25519_key": b"x"}),
            lambda g: g.root.update({"/etc/systemd/system/multi-user.target.wants/garm.service": stat.S_IFLNK}),
            lambda g: g.root.update({"/usr/libexec/incus/incusd": b"substituted"}),
            lambda g: g.root.update({"/var/lib/dpkg": stat.S_IFLNK}),
        ):
            proof = review(b"fixture")
            guest = DummyGuest(proof)
            alteration(guest)
            with self.assertRaises(scan.Refused):
                scan.inspect_filesystems(guest, proof["packages"])

    def test_superblock_refuses_recovery_unclean_missing_or_ambiguous(self):
        for key, value in (
            ("Filesystem state", "clean with errors"),
            ("Filesystem state", "not clean"),
            ("Filesystem state", None),
            ("Filesystem features", "has_journal extent needs_recovery"),
            ("Filesystem features", "has_journal extent orphan_present"),
            ("Filesystem features", "has_journal extent unreviewed"),
            ("Filesystem features", "has_journal extent extent"),
            ("Journal device", "0x0002"),
            ("First orphan inode", "12"),
        ):
            proof = review(b"fixture")
            guest = DummyGuest(proof)
            guest.superblock = [(k, v) for k, v in guest.superblock if k != key]
            if value is not None:
                guest.superblock.append((key, value))
            with self.subTest(key=key, value=value), self.assertRaises(scan.Refused):
                scan.inspect_filesystems(guest, proof["packages"])
            self.assertEqual(guest.calls, ["ext4-superblock-read-only"])
        proof = review(b"fixture")
        guest = DummyGuest(proof)
        guest.superblock.append(("Filesystem state", "clean"))
        with self.assertRaises(scan.Refused):
            scan.inspect_filesystems(guest, proof["packages"])

    def test_incus_version_matches_phase_one_contract(self):
        image = b"fixture"
        proof = review(image)
        DummyGuest(proof)
        def validate(version):
            proof["packages"]["incus"]["version"] = version
            encoded = json.dumps(proof, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            return scan.checked_review(encoded, len(image), hash_bytes(image), "a" * 64)
        for valid in ("6.0.4-2", "1:7.0.1-5~bpo13+1"):
            self.assertEqual(validate(valid)["incus"]["version"], valid)
        for invalid in ("5.4-1", "8.0-1", "7", "7.a", "7.0-"):
            with self.subTest(version=invalid), self.assertRaises(scan.Refused):
                validate(invalid)

    def test_status_refuses_unpacked_duplicate_and_pending_trigger(self):
        row = b"Package: x\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n"
        for raw in (row + b"\n" + row, row + b"Triggers-Pending: ldconfig\n",
                    row.replace(b"ok installed", b"ok unpacked"), row + b"Package: y\n"):
            with self.assertRaises(scan.Refused):
                scan.cp_status(raw)
        with self.assertRaises((ValueError, scan.Refused)):
            scan.strict_json(b'{"x":1,"x":2}\n')
        with self.assertRaises((ValueError, scan.Refused)):
            scan.strict_json(b'{"x":1e1000}\n')


if __name__ == "__main__":
    unittest.main()
