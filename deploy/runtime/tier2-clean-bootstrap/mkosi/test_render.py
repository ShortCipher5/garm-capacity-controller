import hashlib
import io
import json
import tarfile
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest

import render


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def package(name, version):
    return {"name": name, "version": version, "architecture": "amd64", "source_name": name,
            "source_version": version, "suite": "trixie",
            "filename": f"pool/main/{name[0]}/{name}/{name}_{version}_amd64.deb",
            "sha256": sha(name.encode()), "size": len(name)}


def make_lock():
    payloads = []
    for name in sorted(render.REQ):
        payloads.append(package(name, "6.0.4-1" if name.startswith("incus") else "1.0-1"))
    suites = []
    for name, archive, _, _ in render.decode_lock.__globals__["SUITES"]:
        suites.append({"name": name, "archive": archive, "release_date": "2026-01-01T00:00:00Z",
                       "valid_until": "2026-01-08T00:00:00Z",
                       "inrelease": {"sha256": sha(b"r"), "size": 1},
                       "keyring": {"sha256": sha(b"k"), "size": 1},
                       "required_signer_fingerprints": ["A" * 40],
                       "packages_index": {"sha256": sha(b"p"), "size": 1, "path": "main/binary-amd64/Packages.xz"}})
    return {"schema": "protected-guest-debian-inputs-v1", "distribution": "debian", "architecture": "amd64",
            "snapshot": "2026-01-02T00:00:00Z", "suites": suites, "packages": payloads}


class RenderTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.lock = make_lock()

    def stage(self, extra=None, tamper=None, append=b"", release_edit=None):
        encoded = json.dumps(self.lock).encode()
        (self.root / "debian-input-lock.json").write_bytes(encoded)
        index = bytearray()
        with tarfile.open(self.root / "mirror.tar", "w", format=tarfile.USTAR_FORMAT) as t:
            def add(name, data, type=tarfile.REGTYPE):
                m = tarfile.TarInfo(name)
                m.type, m.size = type, len(data)
                t.addfile(m, io.BytesIO(data))
            for row in self.lock["packages"]:
                blob = row["name"].encode()
                add(row["filename"], (b"?" * len(blob)) if row["name"] == tamper else blob)
                index.extend(f"Package: {row['name']}\nVersion: {row['version']}\nArchitecture: {row['architecture']}\nFilename: {row['filename']}\nSize: {row['size']}\nSHA256: {row['sha256']}\n\n".encode())
            add(render.INDEX, bytes(index))
            releases = (b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nCodename: trixie\n"
                        b"Date: Fri, 02 Jan 2026 00:00:00 UTC\nValid-Until: Wed, 07 Jan 2026 00:00:00 UTC\nSHA256:\n " +
                        sha(index).encode() + b" " + str(len(index)).encode() + b" main/binary-amd64/Packages\n"
                        b"-----BEGIN PGP SIGNATURE-----\ninvalid fixture signature\n-----END PGP SIGNATURE-----\n")
            add(render.RELEASE, release_edit(releases) if release_edit else releases)
            if extra:
                add(*extra)
        with (self.root / "mirror.tar").open("ab") as f:
            f.write(append)
        (self.root / "builder.tar").write_bytes(b"synthetic builder")
        (self.root / "mirror-keyring.gpg").write_bytes(b"synthetic keyring")
        return tuple(sha((self.root / name).read_bytes()) for name in
                     ("debian-input-lock.json", "builder.tar", "mirror.tar", "mirror-keyring.gpg"))

    def test_fixed_render_uses_all_exact_requested_packages(self):
        pins = self.stage()
        out = render.render(self.root, *pins)
        self.assertEqual(render.render(self.root, *pins), out)
        self.assertIn("LocalMirror=file:///run/garm-clean-build/mirror", out)
        self.assertIn("[Build]\nWithNetwork=no", out)
        self.assertIn("RepositoryKeyCheck=yes", out)
        self.assertNotIn("http", out)
        for row in self.lock["packages"]:
            self.assertIn(f"{row['name']}={row['version']}", out)
        self.assertIn("Format=disk", out)
        src = Path("mkosi.sandbox/etc/apt/sources.list.d/mkosi.sources").read_text()
        conf = Path("mkosi.sandbox/etc/apt.conf").read_text()
        self.assertIn("Signed-By: /run/garm-clean-build/mirror-keyring.gpg", src)
        self.assertNotIn("Trusted:", src)
        self.assertIn('Dir::Etc::sourceparts "-";', conf)

    def test_pinned_two_partition_uki_layout(self):
        here = Path(__file__).resolve().parent
        files = sorted((here / "mkosi.repart").glob("*.conf"))
        self.assertEqual([x.name for x in files], ["10-esp.conf", "20-root.conf"])
        self.assertEqual(files[0].read_text().splitlines(),
                         ["[Partition]", "Type=esp", "Format=vfat", "CopyFiles=/efi:/",
                          "SizeMinBytes=512M", "SizeMaxBytes=512M"])
        self.assertEqual(files[1].read_text().splitlines(),
                         ["[Partition]", "Type=root-x86-64", "Format=ext4", "CopyFiles=/:",
                          "SizeMinBytes=8G", "SizeMaxBytes=8G"])
        rendered = render.render(self.root, *self.stage())
        self.assertIn("Bootloader=uki\n", rendered)
        self.assertIn("BiosBootloader=none\n", rendered)

    def test_wrong_package_or_extra_mirror_inputs_fail(self):
        for kwargs in ({"tamper": "incus"}, {"extra": ("unapproved.deb", b"x")},
                       {"extra": ("dists/trixie/InRelease", b"duplicate")},
                       {"extra": ("dists", b"", tarfile.SYMTYPE)},
                       {"append": b"hidden trailing bytes"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                render.render(self.root, *self.stage(**kwargs))

    def test_bad_validity_field_or_unrelated_checksum_refused(self):
        valid = b"Valid-Until: Wed, 07 Jan 2026 00:00:00 UTC"
        for bad in (b"Valid-Until:", b"Valid-Until: ", b"Valid-Until: never",
                    b"Valid-Until: Fri, 02 Jan 2026 00:00:00 UTC",
                    valid + b"\nvalid-until: Wed, 07 Jan 2026 00:00:00 UTC"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render.render(self.root, *self.stage(release_edit=lambda s: s.replace(valid, bad)))
        def moved(raw):
            return raw.replace(b"SHA256:\n ", b"SHA256:\nUnrelated:\n ")
        with self.assertRaises(ValueError):
            render.render(self.root, *self.stage(release_edit=moved))

    def test_wrong_independent_builder_key_or_mirror_pins_fail(self):
        pins = self.stage()
        for idx in range(len(pins)):
            with self.subTest(idx=idx), self.assertRaises(ValueError):
                changed = list(pins)
                changed[idx] = sha(b"different")
                render.render(self.root, *changed)

    def test_partial_and_alternative_packages_fail(self):
        original = list(self.lock["packages"])
        self.lock["packages"] = [p for p in original if p["name"] != "dnsmasq-base"]
        with self.assertRaises(ValueError):
            render.render(self.root, *self.stage())
        self.lock["packages"] = sorted(original + [package("dnsmasq-base-lua", "1.0-1")], key=lambda p: p["name"])
        with self.assertRaises(ValueError):
            render.render(self.root, *self.stage())


if __name__ == "__main__":
    unittest.main()
