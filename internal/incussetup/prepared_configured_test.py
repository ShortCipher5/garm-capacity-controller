import copy
import hashlib
import http.client
import signal
import socket
import threading
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch
import ssl

here = Path(__file__).resolve().parent
witness = {"__name__": "_witness_test"}
exec(compile((here / "prepared_configured.py").read_bytes(),
             "prepared_configured.py", "exec"), witness)
token = "a" * 64
version = "6.0.4"
listen = "192.168.20.5:8443"
der = b"synthetic DER"
certificate = hashlib.sha256(der).hexdigest()


class ConfiguredWitness(TestCase):
    def setup_fixture(self):
        request = {"baseline": {}, "nonce": token, "listen": listen,
                   "leaf_sha256": certificate, "server_version": version}
        successful_reads = {
            "/1.0": {
                "auth": "trusted", "config": {"core.https_address": listen},
                "environment": {"server": "incus", "server_clustered": False,
                                "server_version": version, "certificate_fingerprint": certificate,
                                "certificate": ssl.DER_cert_to_PEM_cert(der)},
            },
            "/1.0/profiles/default": {"name": "default", "devices": {
                "root": {"type": "disk", "path": "/", "pool": "garm-dir"},
            }},
            "/1.0/storage-pools?recursion=1": [
                {"name": "garm-dir", "status": "Created", "driver": "dir"},
            ],
        }
        witness["_recipe"] = {"os_supported": lambda: True,
                              "incus_socket_identity": Mock(return_value=(1, 2, 3)),
                              "clean_packages": Mock(return_value="b" * 64)}
        return request, successful_reads

    def run_fixture(self, req, inventory, leaf=der, scope=Mock()):
        remote = Mock(return_value=leaf)
        with patch.dict(witness, {"read_scope": scope}):
            result = witness["observe"](req, lambda path: copy.deepcopy(inventory[path]), remote)
        remote.assert_called_with("192.168.20.5", 8443)
        self.assertEqual(remote.call_count, 2)
        return result

    def test_success_points_to_same_authorized_leaf(self):
        req, data = self.setup_fixture()
        scope = Mock()
        out = self.run_fixture(req, data, scope=scope)
        self.assertEqual(out, {"nonce": token, "server_version": version,
                               "leaf_sha256": certificate, "root_pool": "garm-dir",
                               "package_state_sha256": "b" * 64})
        self.assertEqual(scope.call_count, 2)
        self.assertEqual(witness["_recipe"]["clean_packages"].call_count, 2)

    def test_no_tls_dial_for_wrong_scope_or_listener(self):
        req, data = self.setup_fixture()
        try_tls = Mock(side_effect=AssertionError("must not dial"))
        with patch.dict(witness, {"read_scope": Mock(side_effect=ValueError("boot changed"))}):
            with self.assertRaisesRegex(ValueError, "boot changed"):
                witness["observe"](req, data.__getitem__, try_tls)
        with patch.dict(witness, {"read_scope": Mock()}):
            data["/1.0"]["config"]["core.https_address"] = "192.168.20.5:8444"
            with self.assertRaisesRegex(ValueError, "identity changed"):
                witness["observe"](req, data.__getitem__, try_tls)
        self.assertEqual(try_tls.call_count, 0)

    def test_negative_evidence_not_ready(self):
        req, data = self.setup_fixture()
        with self.assertRaisesRegex(ValueError, "actual listener leaf differs"):
            self.run_fixture(req, data, b"unrecognized leaf")
        data["/1.0/storage-pools?recursion=1"][0]["driver"] = "zfs"
        with self.assertRaisesRegex(ValueError, "unqualified stock pool"):
            self.run_fixture(req, data)

    def test_rejects_package_or_socket_drift(self):
        req, data = self.setup_fixture()
        witness["_recipe"]["clean_packages"].side_effect = ["b" * 64, "c" * 64]
        with self.assertRaisesRegex(ValueError, "configured facts changed"):
            self.run_fixture(req, data)
        req, data = self.setup_fixture()
        witness["_recipe"]["incus_socket_identity"].side_effect = [(1, 2, 3), (1, 2, 4)]
        with self.assertRaisesRegex(ValueError, "daemon socket changed"):
            self.run_fixture(req, data)

    def test_addresses_and_wire(self):
        for address in ("localhost:22", "127.0.0.1:22", "192.168.20.5:022",
                        "[fe80::1]:22", "10.0.0.1:0", "[fc00::1%eth0]:22"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                witness["checked_endpoint"](address)
        self.assertEqual(witness["checked_endpoint"]("[fd12::2]:8443"), ("fd12::2", 8443))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            witness["unique_object"]([("nonce", token), ("nonce", token)])


    def test_remote_deadline_applies_to_partial_http_body(self):
        outer, peer = socket.socketpair()
        thread_stop = threading.Event()

        class FixtureHTTP(http.client.HTTPConnection):
            def connect(self):
                outer.settimeout(5)
                self.sock = outer

        def dribble():
            try:
                # Continuously send body bytes with no five-second inactivity
                # gap, but never finish the declared response before the cap.
                peer.recv(4096)
                while not thread_stop.wait(0.02):
                    peer.sendall(b" ")
            except OSError:
                pass  # The deadline closes the synthetic client.

        thread = threading.Thread(target=dribble, daemon=True)
        previous = signal.getsignal(signal.SIGALRM)
        with outer, peer, patch.dict(witness, {"_recipe": {"UnixHTTP": FixtureHTTP, "LIMIT": 1024}}):
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{")
            thread.start()
            try:
                with self.assertRaises(witness["WitnessDeadline"]):
                    witness["bounded_observation"](lambda: witness["unix_api"]("/1.0"), seconds=0.25)
                self.assertEqual(signal.getsignal(signal.SIGALRM), previous)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
            finally:
                thread_stop.set()
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                thread.join(1)
        self.assertFalse(thread.is_alive())
