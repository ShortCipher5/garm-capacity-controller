"""Pure Bubblewrap plan assertions: never create fds, mounts or children."""
from datetime import datetime, timedelta, timezone
import unittest

import sqv_isolated_plan as plan


class IsolatedPlanTest(unittest.TestCase):
    def setUp(self):
        self.inputs = dict(
            platform="linux/amd64",
            helper_sha256="573236e5328ac2ebb08f59ae3a9805b4f8d12bdef14be8af4450d5463294985f",
            manifest_sha256="bb48763e4b2235e75df3056a86be3d0640529c6f20da36969486ecf408b7f3e4",
            archive_sha256="1e50307a8cb930d2a55c5802e467ff5f2ec2ed4ea22b6e487a2187925fafb2ca",
            runtime_fds={
                "lib/libnettle.so.8.10": 19,
                "lib/libhogweed.so.6.10": 18,
                "lib/libgmp.so.10.5.0": 17,
                "lib/libgcc_s.so.1": 16,
                "lib/libc.so.6": 15,
                "lib/ld-linux-x86-64.so.2": 14,
                "bin/sqv": 13,
            },
            policy_fd=20, keyring_fd=21, envelope_fd=22, cleartext_writer_fd=23,
            reference_time=datetime(2026, 9, 18, tzinfo=timezone.utc),
            not_before=datetime(2026, 9, 11, tzinfo=timezone.utc),
            not_after=datetime(2026, 9, 16, tzinfo=timezone.utc),
            policy_as_of=datetime(2026, 9, 18, tzinfo=timezone.utc), threshold=2,
        )

    def compile(self, **kwargs):
        return plan.compile_plan(**(self.inputs | kwargs))

    def test_exact_argv_and_explicit_namespace_flags(self):
        want = (
            "/usr/bin/bwrap",
            "--unshare-user", "--disable-userns",
            "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
            "--cap-drop", "ALL", "--die-with-parent",
            "--clearenv", "--setenv", "LC_ALL", "C",
            "--setenv", "SEQUOIA_CRYPTO_POLICY", "/inputs/policy.toml",
            "--dir", "/bin", "--dir", "/lib", "--dir", "/inputs", "--proc", "/proc",
            "--perms", "0555", "--ro-bind-data", "13", "/bin/sqv",
            "--perms", "0555", "--ro-bind-data", "14", "/lib/ld-linux-x86-64.so.2",
            "--perms", "0444", "--ro-bind-data", "15", "/lib/libc.so.6",
            "--perms", "0444", "--ro-bind-data", "16", "/lib/libgcc_s.so.1",
            "--perms", "0444", "--ro-bind-data", "17", "/lib/libgmp.so.10.5.0",
            "--perms", "0444", "--ro-bind-data", "18", "/lib/libhogweed.so.6.10",
            "--perms", "0444", "--ro-bind-data", "19", "/lib/libnettle.so.8.10",
            "--perms", "0444", "--ro-bind-data", "20", "/inputs/policy.toml",
            "--perms", "0444", "--ro-bind-data", "21", "/inputs/archive-keyring.pgp",
            "--perms", "0444", "--ro-bind-data", "22", "/inputs/InRelease",
            "--symlink", "libgmp.so.10.5.0", "/lib/libgmp.so.10",
            "--symlink", "libhogweed.so.6.10", "/lib/libhogweed.so.6",
            "--symlink", "libnettle.so.8.10", "/lib/libnettle.so.8",
            "--chmod", "0555", "/bin", "--chmod", "0555", "/lib", "--chmod", "0555", "/inputs",
            "--remount-ro", "/proc", "--remount-ro", "/", "--chdir", "/", "--",
            "/lib/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", "/lib", "/bin/sqv",
            "--time=2026-09-18T00:00:00Z", "--policy-as-of=2026-09-18T00:00:00Z",
            "--not-before=2026-09-11T00:00:00Z", "--not-after=2026-09-16T00:00:00Z",
            "--signatures=2", "--keyring=/inputs/archive-keyring.pgp", "--output=/proc/self/fd/23",
            "--cleartext", "/inputs/InRelease",
        )
        actual = self.compile()
        self.assertEqual(actual.argv, want)
        self.assertEqual(actual.setup_fds, tuple(range(13, 23)))
        self.assertEqual(actual.cleartext_writer_fd, 23)
        self.assertEqual(actual.pass_fds, tuple(range(13, 24)))

    def test_refuses_any_candidate_substitution(self):
        for key in ("platform", "helper_sha256", "manifest_sha256", "archive_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "candidate"):
                self.compile(**{key: "0" * 64})

    def test_refuses_missing_extra_or_redirected_runtime_path(self):
        fds = self.inputs["runtime_fds"].copy()
        del fds["bin/sqv"]
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.compile(runtime_fds=fds)
        fds["/bin/sh"] = 13
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.compile(runtime_fds=fds)
        fds = self.inputs["runtime_fds"] | {"lib/libnettle.so.8": 29}
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.compile(runtime_fds=fds)

    def test_refuses_duplicate_or_invalid_descriptor_numbers(self):
        fds = self.inputs["runtime_fds"] | {"bin/sqv": 14}
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.compile(runtime_fds=fds)
        for name, value in (("cleartext_writer_fd", 20), ("envelope_fd", 21), ("policy_fd", 15)):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "duplicate"):
                self.compile(**{name: value})
        for value in (True, "3", 1, 2, -1, 1 << 31):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "handoff FD"):
                self.compile(cleartext_writer_fd=value)

    def test_refuses_different_timestamps_and_thresholds(self):
        for value in (None, "2026-09-18", datetime(2026, 9, 18), datetime(
            2026, 9, 18, 8, tzinfo=timezone(timedelta(hours=8))
        ), datetime(2026, 9, 18, microsecond=1, tzinfo=timezone.utc)):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "UTC second"):
                self.compile(policy_as_of=value)
        with self.assertRaisesRegex(ValueError, "time window"):
            self.compile(not_after=datetime(2026, 9, 19, tzinfo=timezone.utc))
        for value in (True, 0, 17, "2"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "threshold"):
                self.compile(threshold=value)

    def test_no_launch_api_or_bypass_options(self):
        actual = self.compile(cleartext_writer_fd=31)
        self.assertIn("--output=/proc/self/fd/31", actual.argv)
        self.assertEqual(actual.pass_fds[-1], 31)
        self.assertEqual(actual.argv.count("--ro-bind-data"), len(actual.setup_fds))
        for prohib in ("--bind", "--ro-bind", "--share-net", "--unshare-user-try", "--userns",
                       "--pidns", "--dev", "--dev-bind", "--new-session", "--sync-fd"):
            self.assertNotIn(prohib, actual.argv)
        self.assertFalse(hasattr(actual, "run"))


if __name__ == "__main__":
    unittest.main()
