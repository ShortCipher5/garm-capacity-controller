"""Real local subprocess fixture; no production executable or signed evidence."""
from contextlib import ExitStack
import os
import signal
import stat
import subprocess
import time
import unittest
from unittest.mock import patch

from assemble_sqv_verifier import FILES
from sqv_child_lifecycle import _ChildLost, _abort_own_child, _finish_owned_child
from sqv_owned_reader_drain import Drained
from sqv_staging_fds import _owned


_FIXTURE_FILES = tuple((name, b"unexecuted runtime fixture") for name in sorted(FILES))
_INPUTS = (b"synthetic policy", b"synthetic keyring", b"synthetic envelope")
_OPERATIONS = ("ok", "fail-after-eof", "overflow", "stall-after-eof", "stall-before-eof")
_CHILD = """import os, sys, time
mode = sys.argv[1]
policy, keyring, envelope, cleartext = map(int, sys.argv[2:6])
if any(os.read(fd, 64) != expected or os.read(fd, 1) for fd, expected in zip(
    (policy, keyring, envelope), (b'synthetic policy', b'synthetic keyring', b'synthetic envelope')
)):
    os._exit(98)
if mode == 'stall-before-eof':
    time.sleep(60)
os.write(cleartext, b'fixture cleartext\\n')
os.write(1, b'x' * 657 if mode == 'overflow' else b'fixture stdout\\n')
os.write(2, b'fixture diagnostic\\n')
for fd in (cleartext, 1, 2):
    os.close(fd)
if mode == 'stall-after-eof':
    time.sleep(60)
os._exit(23 if mode == 'fail-after-eof' else 0)
"""


def _run_fixture(mode, *, timeout=4.0, observed=None):
    """Return diagnostic Drained only after our successful exit and all EOFs.

    Sole child reaping and exclusive ownership of the fresh FDs are required.
    The monotonic budget starts before spawn and late spawn is refused, but
    once entered, kernel spawn itself cannot be interrupted by this helper.
    Failure either kills and reaps the fixture child or returns explicit
    failure without output. No output here can construct VerifiedCleartext.
    """
    if type(mode) is not str or mode not in _OPERATIONS:
        raise ValueError("unknown sealed-transport fixture mode")
    if type(timeout) not in (float, int) or not 0 < timeout <= 5:
        raise ValueError("invalid fixture timeout")
    # Do not accept a process disposition that can discard the child's exit.
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise RuntimeError("fixture requires default SIGCHLD and exclusive reaping")
    with ExitStack() as stack:
        exe = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
        stack.callback(os.close, exe)
        if exe < 3 or not stat.S_ISREG(os.fstat(exe).st_mode):
            raise RuntimeError("fixture interpreter descriptor unavailable")
        staged = stack.enter_context(_owned(_FIXTURE_FILES, *_INPUTS))
        handoff = staged.borrow_handoff()
        executable = f"/proc/self/fd/{exe}"
        args = (executable, "-I", "-S", "-B", "-c", _CHILD, mode,
                *(str(fd) for fd in (handoff.policy_fd, handoff.keyring_fd,
                                     handoff.envelope_fd, handoff.cleartext_writer_fd)))
        deadline = time.monotonic() + timeout
        child = subprocess.Popen(args, executable=executable, cwd="/", env={"LC_ALL": "C"},
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
                                 pass_fds=(exe, *handoff.pass_fds))
        if observed is not None:
            observed.append(child)
        return _finish_owned_child(child, staged, deadline=deadline)



class ChildLifecycleTests(unittest.TestCase):
    def test_returns_only_exact_child_streams_after_successful_reap(self):
        children = []
        output = _run_fixture("ok", observed=children)
        self.assertEqual(output, Drained(b"fixture cleartext\n", b"fixture stdout\n", b"fixture diagnostic\n"))
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].returncode, 0)
        self.assertTrue(children[0].stdout.closed)
        self.assertTrue(children[0].stderr.closed)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)

    def test_eof_is_not_a_successful_exit(self):
        children = []
        with self.assertRaisesRegex(RuntimeError, "exited unsuccessfully"):
            _run_fixture("fail-after-eof", observed=children)
        self.assertEqual(children[0].returncode, 23)

    def test_refuses_oversize_and_reaps(self):
        children = []
        with self.assertRaisesRegex(ValueError, "output limit"):
            _run_fixture("overflow", observed=children)
        self.assertIn(children[0].returncode, (0, -signal.SIGKILL))
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)

    def test_bounded_eof_and_exit_stalls_reap_without_output(self):
        for mode in ("stall-before-eof", "stall-after-eof"):
            with self.subTest(mode=mode):
                children = []
                with self.assertRaises(TimeoutError):
                    _run_fixture(mode, timeout=0.4, observed=children)
                self.assertEqual(children[0].returncode, -signal.SIGKILL)
                self.assertTrue(children[0].stdout.closed)
                self.assertTrue(children[0].stderr.closed)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(children[0].pid, os.WNOHANG)


    def test_abort_refuses_to_signal_on_explicit_ownership_loss(self):
        class Child:
            pid = 1234
            returncode = None

        for pidfd in (None, 6):
            with self.subTest(pidfd=pidfd), \
                    patch("sqv_child_lifecycle.os.waitpid", side_effect=ChildProcessError) as wait, \
                    patch("sqv_child_lifecycle.os.kill") as numeric, \
                    patch("sqv_child_lifecycle.signal.pidfd_send_signal", create=True) as held:
                with self.assertRaises(_ChildLost):
                    _abort_own_child(Child(), pidfd)
                wait.assert_called_once_with(1234, os.WNOHANG)
                numeric.assert_not_called()
                held.assert_not_called()

    def test_abort_reaps_before_signaling_and_prefers_held_identity(self):
        class Child:
            pid = 1234
            returncode = None

        with patch("sqv_child_lifecycle.os.waitpid", return_value=(1234, 0)), \
                patch("sqv_child_lifecycle.os.kill") as numeric, \
                patch("sqv_child_lifecycle.signal.pidfd_send_signal", create=True) as held:
            child = Child()
            _abort_own_child(child, 6)
            numeric.assert_not_called()
            held.assert_not_called()
            self.assertEqual(child.returncode, 0)

        with patch("sqv_child_lifecycle.os.waitpid",
                   side_effect=((0, 0), (1234, signal.SIGKILL))), \
                patch("sqv_child_lifecycle.os.kill") as numeric, \
                patch("sqv_child_lifecycle.signal.pidfd_send_signal", create=True) as held:
            child = Child()
            _abort_own_child(child, 6)
            numeric.assert_not_called()
            held.assert_called_once_with(6, signal.SIGKILL)
            self.assertEqual(child.returncode, -signal.SIGKILL)
