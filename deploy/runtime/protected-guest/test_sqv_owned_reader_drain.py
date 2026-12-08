from contextlib import contextmanager
import os
import time
import unittest
from unittest.mock import patch

import sqv_owned_reader_drain as reader


@contextmanager
def pipes():
    rows = [list(os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)) for _ in range(3)]
    try:
        yield rows
    finally:
        for row in rows:
            for fd in row:
                if fd is not None:
                    os.close(fd)


def send(row, data):
    if data:
        os.write(row[1], data)
    os.close(row[1])
    row[1] = None


class DrainTests(unittest.TestCase):
    def read(self, rows, seconds=1):
        return reader.drain(*(r[0] for r in rows), deadline=time.monotonic() + seconds)

    def test_all_outputs_and_borrowed_state(self):
        with pipes() as rows:
            for row, data in zip(rows, (b"plain", b"stdout", b"stderr"), strict=True):
                send(row, data)
            self.assertEqual(self.read(rows), reader.Drained(b"plain", b"stdout", b"stderr"))
            for fd, _ in rows:
                self.assertEqual(os.read(fd, 1), b"")
                self.assertFalse(os.get_blocking(fd))
                self.assertFalse(os.get_inheritable(fd))

    def test_each_role_accepts_its_exact_distinct_cap(self):
        with pipes() as rows:
            expected = (b"123456", b"123", b"1234")
            for row, data in zip(rows, expected, strict=True):
                send(row, data)
            with patch.multiple(reader, MAX_INRELEASE=6, _STDOUT_LIMIT=3, _STDERR_LIMIT=4):
                self.assertEqual(self.read(rows), reader.Drained(*expected))

    def test_limit_each_channel_without_closing_any(self):
        for channel in range(3):
            with self.subTest(channel=channel), pipes() as rows:
                for i, row in enumerate(rows):
                    send(row, b"123" if i == channel else b"12")
                with (patch.multiple(reader, MAX_INRELEASE=2, _STDOUT_LIMIT=2, _STDERR_LIMIT=2),
                      self.assertRaisesRegex(ValueError, "output limit")):
                    self.read(rows)
                for fd, _ in rows:
                    os.fstat(fd)
                    self.assertFalse(os.get_blocking(fd))

    def test_refuses_duplicates_including_aliased_kernel_pipe(self):
        with pipes() as rows:
            a, b, c = (row[0] for row in rows)
            d = os.dup(a)
            try:
                for fds in ((a, a, c), (a, d, c)):
                    with self.assertRaisesRegex(ValueError, "distinct"):
                        reader.drain(*fds, deadline=time.monotonic()+1)
            finally:
                os.close(d)

    def test_refuses_writer_blocking_reader_and_non_fifo(self):
        with pipes() as rows:
            a, b, c = (row[0] for row in rows)
            file = os.open("/dev/null", os.O_RDONLY | os.O_NONBLOCK)
            try:
                for wrong in (rows[1][1], file):
                    with self.assertRaisesRegex(ValueError, "read-only"):
                        reader.drain(a, wrong, c, deadline=time.monotonic()+1)
                os.set_blocking(b, True)
                with self.assertRaisesRegex(ValueError, "nonblocking"):
                    self.read(rows)
                self.assertTrue(os.get_blocking(b))
            finally:
                os.close(file)

    def test_past_invalid_and_post_eof_deadline(self):
        with pipes() as rows:
            for bad in (float("inf"), float("nan"), True):
                with self.assertRaisesRegex(ValueError, "finite"):
                    reader.drain(*(r[0] for r in rows), deadline=bad)
            with self.assertRaises(TimeoutError):
                self.read(rows, seconds=-1)
            for row in rows:
                send(row, b"")
            # #1 initial, #2 poll, #3-5 three reads, #6 publication.
            with patch.object(reader.time, "monotonic", side_effect=[0] * 5 + [1]):
                with self.assertRaises(TimeoutError):
                    reader.drain(*(r[0] for r in rows), deadline=1)

    def test_open_writer_hits_elapsed_deadline(self):
        with pipes() as rows:
            send(rows[1], b"ok")
            send(rows[2], b"")
            with self.assertRaises(TimeoutError):
                self.read(rows, seconds=.03)
            os.fstat(rows[0][0])
