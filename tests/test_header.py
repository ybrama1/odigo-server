"""Unit tests for the 11-byte message header."""

import unittest

from odigo_server.exceptions import MessageDecodingError
from odigo_server.header import (
    MAX_SEQ,
    MessageHeader,
    TYPE_ACK,
    TYPE_NACK,
    TYPE_NORMAL,
)
from tests.helpers import header


class TestHeader(unittest.TestCase):
    def test_parse_normal(self):
        h = MessageHeader.parse(header(opcode=41, msg_id=0x12345678))
        self.assertEqual(h.opcode, 41)
        self.assertEqual(h.type_ver, TYPE_NORMAL)
        self.assertEqual(h.msg_id, 0x12345678)
        self.assertFalse(h.compressed)
        self.assertFalse(h.is_ack)

    def test_ack_selected_by_type_byte(self):
        # verified: ACK is header type byte 2, NACK is 3 - not an opcode
        h = MessageHeader.parse(header(opcode=1, type_ver=2))
        self.assertTrue(h.is_ack)
        h = MessageHeader.parse(header(opcode=2, type_ver=3))
        self.assertTrue(h.is_nack)
        self.assertEqual(h.type_ver, TYPE_NACK)
        self.assertFalse(MessageHeader.parse(header(opcode=1)).is_ack)

    def test_compression_bit_steals_opcode_msb(self):
        h = MessageHeader.parse(header(opcode=5, compressed=True))
        self.assertTrue(h.compressed)
        self.assertEqual(h.opcode, 5)  # flag bit masked back out

    def test_seq_bounds_enforced(self):
        # CNwMessage::Decode rejects seq/total_seq > 0x14
        with self.assertRaises(MessageDecodingError):
            MessageHeader.parse(header(opcode=5, seq=MAX_SEQ + 1))
        with self.assertRaises(MessageDecodingError):
            MessageHeader.parse(header(opcode=5, total_seq=MAX_SEQ + 1))
        # boundary itself is legal
        MessageHeader.parse(header(opcode=5, seq=MAX_SEQ, total_seq=MAX_SEQ))

    def test_short_buffer(self):
        with self.assertRaises(MessageDecodingError):
            MessageHeader.parse(b"\x00\x05\x43")

    def test_roundtrip(self):
        h = MessageHeader(opcode=27, type_ver=0x43, msg_id=9, seq=1, total_seq=2)
        h2 = MessageHeader.parse(h.build())
        self.assertEqual(h, h2)


if __name__ == "__main__":
    unittest.main()
