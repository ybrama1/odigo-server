"""Unit tests for the wire primitives (BufferReader)."""

import struct
import unittest

from odigo_server.buffer_reader import BufferReader
from odigo_server.exceptions import MessageDecodingError


class TestPrimitives(unittest.TestCase):
    def test_byte_short_long_big_endian(self):
        r = BufferReader(b"\x12\x34\x56" + struct.pack(">I", 0xDEADBEEF))
        self.assertEqual(r.read_byte(), 0x12)
        self.assertEqual(r.read_short(), 0x3456)
        self.assertEqual(r.read_long(), 0xDEADBEEF)

    def test_long_long_high_dword_first(self):
        # standard network order: high dword first [V ReadLongLong]
        r = BufferReader(struct.pack(">II", 0x11111111, 0x22222222))
        self.assertEqual(r.read_long_long(), 0x1111111122222222)

    def test_boolean_true_iff_one(self):
        # verified: True iff the byte == 1 [V ReadBoolean]
        r = BufferReader(b"\x00\x01\x02")
        self.assertFalse(r.read_boolean())
        self.assertTrue(r.read_boolean())
        self.assertFalse(r.read_boolean())  # 2 is not True

    def test_read_int_alias(self):
        r = BufferReader(struct.pack(">I", 7))
        self.assertEqual(r.read_int(), 7)

    def test_float(self):
        r = BufferReader(struct.pack(">f", 1.5))
        self.assertAlmostEqual(r.read_float(), 1.5)

    def test_colorref_swizzle(self):
        # verified transform [V 0x100167d0]:
        # result = ((raw >> 16) & 0xFF) | ((raw & 0xFFFF) << 8)
        r = BufferReader(struct.pack(">I", 0x00112233))
        self.assertEqual(r.read_colorref(), 0x00223311)

    def test_string_bytes_long_prefix(self):
        r = BufferReader(struct.pack(">H", 5) + "hello".encode("cp1255"))
        self.assertEqual(r.read_string_bytes(), "hello")

    def test_string_bytes_short_prefix(self):
        r = BufferReader(b"\x03abc")
        self.assertEqual(r.read_string_bytes(short_length=True), "abc")

    def test_string_utf(self):
        text = "שלום"
        raw = text.encode("utf-8")
        r = BufferReader(struct.pack(">H", len(raw)) + raw)
        self.assertEqual(r.read_string_utf(), text)

    def test_hebrew_ansi_charset(self):
        raw = "שלום".encode("cp1255")
        r = BufferReader(bytes([len(raw)]) + raw)
        self.assertEqual(r.read_string_bytes(short_length=True), "שלום")

    def test_bytes_with_len(self):
        r = BufferReader(struct.pack(">H", 3) + b"\xaa\xbb\xcc")
        self.assertEqual(r.read_bytes_with_len(), b"\xaa\xbb\xcc")

    def test_bounds_check_raises(self):
        # mirrors CNwMessageDecodingException on every bounds check
        r = BufferReader(b"\x00")
        with self.assertRaises(MessageDecodingError):
            r.read_long()

    def test_skip_to_end_and_rest(self):
        r = BufferReader(b"\x01\x02\x03\x04")
        self.assertEqual(r.read_rest(), b"\x01\x02\x03\x04")
        self.assertEqual(r.remaining, 0)
        r2 = BufferReader(b"\x01\x02\x03\x04")
        r2.skip_to_end()
        self.assertEqual(r2.remaining, 0)


if __name__ == "__main__":
    unittest.main()
