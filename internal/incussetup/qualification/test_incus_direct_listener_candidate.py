import socket
import unittest

from incus_direct_listener_candidate import require_idle_stream


class TestDirectListenerIdleStream(unittest.TestCase):
    def test_idle_socket_with_timeout_is_nonblocking_and_restores_timeout(self):
        local, peer = socket.socketpair()
        with local, peer:
            local.settimeout(3)
            require_idle_stream(local)
            self.assertEqual(local.gettimeout(), 3)

    def test_eof_is_not_a_live_idle_stream_and_restores_timeout(self):
        local, peer = socket.socketpair()
        with local, peer:
            local.settimeout(3)
            peer.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(RuntimeError, "expected live idle held API stream"):
                require_idle_stream(local)
            self.assertEqual(local.gettimeout(), 3)

    def test_pending_bytes_refuse_without_consuming_and_restore_timeout(self):
        local, peer = socket.socketpair()
        with local, peer:
            local.settimeout(3)
            peer.sendall(b"x")
            with self.assertRaisesRegex(RuntimeError, "expected live idle held API stream"):
                require_idle_stream(local)
            self.assertEqual(local.gettimeout(), 3)
            self.assertEqual(local.recv(1), b"x")


if __name__ == "__main__":
    unittest.main()
