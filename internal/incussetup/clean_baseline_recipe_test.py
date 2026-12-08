import contextlib
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import recipe


def baseline():
    now = datetime.datetime.now(datetime.timezone.utc)
    return {"baseline": {"profile_sha256": "a"*64, "image_sha256": "b"*64, "inspection_sha256": "c"*64,
                         "recipe_sha256": "d"*64, "host_provision_sha256": hashlib.sha256(b"synthetic protected issuance\n").hexdigest(),
                         "machine_id_sha256": hashlib.sha256(b"synthetic-machine\n").hexdigest(),
                         "boot_id": "0832bd77-2000-4000-8000-cecf31bbab10", "incus_version": "6.0.4-2",
                         "dnsmasq_base_version": "2.91-1", "issued_at": (now-datetime.timedelta(minutes=1)).isoformat(),
                         "expires_at": (now+datetime.timedelta(hours=1)).isoformat()}}


class CleanBaselineRecipeTests(unittest.TestCase):
    def test_completed_receipt_requires_exact_attempt_and_scope(self):
        attempt, certificate, scope = "a" * 64, "b" * 64, "c" * 64
        pending = f"unknown {attempt}\n".encode("ascii")
        terminal = f"verified {attempt} {certificate} {scope}\n".encode("ascii")
        self.assertEqual(recipe.completed_clean_certificate(pending + terminal, attempt, scope), certificate)
        for raw, expected, expected_scope in (
            (pending, attempt, scope), (terminal, attempt, scope), (pending + terminal[:-1], attempt, scope),
            (pending + terminal + pending, attempt, scope), (pending + terminal, "d" * 64, scope),
            (pending + terminal, attempt, "d" * 64),
        ):
            with self.subTest(raw=raw, expected=expected, scope=expected_scope), self.assertRaises(recipe.Unknown):
                recipe.completed_clean_certificate(raw, expected, expected_scope)

    def test_entrypoint_positive_and_rederived_binding(self):
        clean = baseline()
        nonce = "a"*64
        def source(path, limit):
            if path == "/etc/garm/tier2-clean-host.json":
                return b"synthetic protected issuance\n"
            if path == "/etc/machine-id":
                return b"synthetic-machine\n"
            if path == "/proc/sys/kernel/random/boot_id":
                return (clean["baseline"]["boot_id"] + "\n").encode()
            raise AssertionError("unrelated path")
        with (patch.object(recipe.os, "geteuid", return_value=0),
              patch.object(recipe,"clean_fixed_bytes",side_effect=source),
              patch.object(recipe,"incus_socket_identity",return_value=(1,2,3)) as socket,
              patch.object(recipe,"clean_packages",return_value="1"*64) as package,
              patch.object(recipe,"api",return_value={"environment":{"server_version":"6.0.4","certificate":"synthetic certificate",
                        "certificate_fingerprint":hashlib.sha256(b"fixture der").hexdigest()}}),
              patch.object(recipe.ssl,"PEM_cert_to_DER_cert",return_value=b"fixture der"),
              patch.object(recipe,"inspect",return_value=("pristine","6.0.4")) as inspect,
              patch.object(recipe,"install",side_effect=AssertionError("APT was called")),
              contextlib.redirect_stdout(io.StringIO()) as output):
            recipe.main(["inspect-clean","","",nonce,clean])
            report=json.loads(output.getvalue())
            self.assertEqual({"outcome","state","server_version","nonce","placement_eligible","clean_baseline_receipt"},set(report))
            self.assertIs(report["placement_eligible"],False)
            apply=dict(clean,review_nonce=nonce, review_receipt=report["clean_baseline_receipt"])
            self.assertEqual(("pristine","6.0.4",report["clean_baseline_receipt"]),recipe.clean_observation(apply,"b"*64,True))
            for state in ["missing","configured","manual_review","pristine_missing_dnsmasq"]:
                inspect.return_value=(state,"6.0.4")
                with self.assertRaises(recipe.Unknown):
                    recipe.clean_observation(apply,"b"*64,True)
            inspect.return_value=("configured","6.0.4")
            self.assertEqual(("configured","6.0.4",None),recipe.clean_observation(clean,nonce,readonly_diagnostics=True))
            socket.return_value=None
            self.assertEqual(("manual_review","",None),recipe.clean_observation(clean,nonce,readonly_diagnostics=True))
            socket.return_value=(1,2,3)
            inspect.return_value=("pristine","6.0.4")
            package.return_value="2"*64
            with self.assertRaises(recipe.Unknown):
                recipe.clean_observation(apply,"b"*64,True)
            package.return_value="1"*64
            socket.return_value=(1,2,4)
            with self.assertRaises(recipe.Unknown):
                recipe.clean_observation(apply,"b"*64,True)
            socket.return_value=(1,2,3)
            apply["baseline"]={**apply["baseline"],"host_provision_sha256":"f"*64}
            with self.assertRaises(recipe.Unknown):
                recipe.clean_observation(apply,"b"*64,True)

    def test_late_retained_resources_overrule_earlier_pristine_and_package_receipts(self):
        clean = baseline()
        source = {"/etc/garm/tier2-clean-host.json": b"synthetic protected issuance\n",
                  "/etc/machine-id": b"synthetic-machine\n",
                  "/proc/sys/kernel/random/boot_id": (clean["baseline"]["boot_id"] + "\n").encode()}
        with (patch.object(recipe, "clean_fixed_bytes", side_effect=lambda path, _: source[path]),
              patch.object(recipe, "incus_socket_identity", return_value=(1, 2, 3)),
              patch.object(recipe, "clean_packages", return_value="1"*64) as packages,
              patch.object(recipe, "clean_daemon_certificate", return_value="2"*64),
              patch.object(recipe, "inspect", side_effect=[("pristine", "6.0.4"), ("manual_review", "6.0.4")]) as inspect):
            with self.assertRaises(recipe.Unknown):
                recipe.clean_observation(clean, "a"*64)
            self.assertEqual(2, packages.call_count)
            self.assertEqual(2, inspect.call_count)

    def test_clean_apply_holds_existing_journal_rechecks_and_never_apt(self):
        scenarios = ("good", "good_connector", "intent_changed", "driver", "socket", "certificate",
                     "connector_driver", "connector_socket", "connector_certificate")
        for scenario in scenarios:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "journal"
                real_open = os.open
                real_fstat = os.fstat

                def fixture_fstat(fd):
                    s = real_fstat(fd)
                    return SimpleNamespace(st_uid=0, st_mode=s.st_mode, st_nlink=s.st_nlink)

                def fixture_open(path, *args, **kwargs):
                    return real_open(tmp if path == "/var/lib" else path, *args, **kwargs)

                before_socket = (1, 2, 3)
                before_cert = "8" * 64
                seen = []
                phases = []
                connector = {"synthetic": True} if "connector" in scenario else None

                def check(receipt, nonce, applying, with_identity=False):
                    seen.append((target / "operation").read_text())
                    if scenario == "intent_changed" and len(seen) > 1:
                        raise recipe.Unknown()
                    row = ("pristine", "6.0.4", "d" * 64)
                    return (*row, (before_socket, before_cert, "6.0.4")) if with_identity else row

                def risk_starts(kind):
                    return scenario == kind or scenario == "connector_" + kind and "connector" in phases

                with (patch.object(recipe, "BASE", str(target)),
                      patch.object(recipe.os, "open", side_effect=fixture_open),
                      patch.object(recipe.os, "fstat", side_effect=fixture_fstat),
                      patch.object(recipe, "clean_observation", side_effect=check),
                      patch.object(recipe, "install", side_effect=AssertionError("APT was called")),
                      patch.object(recipe, "initialize", side_effect=lambda: phases.append("init")) as initialize,
                      patch.object(recipe, "bootstrap_connector", side_effect=lambda _: phases.append("connector")) as attach,
                      patch.object(recipe, "inspect", return_value=("configured", "6.0.4")),
                      patch.object(recipe, "incus_socket_identity", side_effect=lambda: (1, 2, 4) if risk_starts("socket") else before_socket),
                      patch.object(recipe, "configured_storage_driver", side_effect=lambda *_: "zfs" if risk_starts("driver") else "dir"),
                      patch.object(recipe, "clean_daemon_leaf", side_effect=lambda *_: ("9"*64 if risk_starts("certificate") else before_cert, b"fixture DER"))):
                    if not scenario.startswith("good"):
                        with self.assertRaises(recipe.Unknown):
                            recipe.apply(("pristine", "6.0.4"), "a"*64, connector, baseline())
                        self.assertEqual("unknown " + "a"*64 + "\n", (target / "operation").read_text())
                        with self.assertRaises(recipe.Unknown):
                            recipe.apply(("pristine", "6.0.4"), "b"*64, connector, baseline())
                    else:
                        result = recipe.apply(("pristine", "6.0.4"), "a"*64, connector, baseline())
                        self.assertEqual(("verified", "configured", "6.0.4"), result[:3])
                        self.assertEqual(before_cert, result[3]["server_certificate_sha256"])
                        self.assertEqual(bool(connector), "enrolled_public_der" in result[3])
                    self.assertEqual(0 if scenario == "intent_changed" else 1, initialize.call_count)
                    self.assertEqual(1 if connector else 0, attach.call_count)
                    self.assertEqual(["", "unknown " + "a"*64 + "\n"], seen)


if __name__ == "__main__":
    unittest.main()
