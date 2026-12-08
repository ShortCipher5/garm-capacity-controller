"""Format-only tests; no verifier process, trust material, or activation."""

from unittest import TestCase

from sqv_primary_signers import parse_primary_signers


def _line(n):
    return f"{n:040X}\n".encode("ascii")


class PrimarySignerStdoutTest(TestCase):
    def test_minimum_and_full_count_preserve_exact_fingerprint_text(self):
        for count in (1, 16):
            with self.subTest(count=count):
                raw = b"".join(_line(n) for n in range(1, count + 1))
                self.assertEqual(parse_primary_signers(raw), tuple(f"{n:040X}" for n in range(1, count + 1)))

    def test_refuses_wrong_type_or_bad_size_before_decoding(self):
        class BytesSubclass(bytes):
            pass

        line = _line(10)
        for value in ("A" * 40 + "\n", bytearray(line), memoryview(line), BytesSubclass(line),
                      None, b"", b"A" * 40, b"A" * 41 + b"\n", b"A" * 64 + b"\n", b"\0" * 4096,
                      b"".join(_line(i) for i in range(1, 18))):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "size or type"):
                    parse_primary_signers(value)

    def test_refuses_noncanonical_data_even_when_total_size_is_valid(self):
        a, b = _line(10), _line(11)
        for value in (a.lower(), b"0" * 40 + b"\n", b"G" + a[1:], b"\xff" + a[1:],
                      b" " + a[1:], a[:-1] + b"\r", a[:-2] + b"\r\n",
                      a[:-1] + b"\x00", a + a, b + a, a[:2] + b"\n" + a[3:]):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "fingerprint"):
                    parse_primary_signers(value)
