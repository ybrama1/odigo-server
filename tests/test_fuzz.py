"""Malformed-input robustness: garbage in must mean a clean DecodeError or
FramingError out, never a crash, and the next good message still works.

The parse pipeline here is exactly what server.Connection runs per message:
strip_auth_block -> Header.parse -> Reassembler.add -> decompress ->
decode_message. Every input below is either accepted as a Message or rejected
with an OdigoError (DecodeError/FramingError) or EOFError; any other
exception is a bug this file exists to catch.
"""

import io
import random
import unittest
import zlib

from odigo_server import transport
from odigo_server.decode import decode_message
from odigo_server.errors import OdigoError
from odigo_server.header import Header, SIZE, strip_auth_block
from tests.wire import AUTH, header, message, u8, u16, u32, u64

RNG = random.Random(0x0D160)
LOGIN = message(5, AUTH + u16(0x414) + u32(1000) + u8(1) + u8(2) + u8(3)
                + u16(9) + u16(0) + u8(1) + b"\x01\x00" + u8(0) + u16(4) + b"\x00")


def parse(buffer):
    """The server's decode pipeline for one message buffer."""
    buffer = strip_auth_block(buffer)
    h = Header.parse(buffer[:SIZE])
    payload = transport.Reassembler().add(h, buffer[SIZE:])
    if payload is None:
        return None
    return decode_message(h, transport.decompress(h, payload))


def controlled(buffer):
    """True when the pipeline accepts the buffer or refuses it cleanly."""
    try:
        parse(buffer)
        return True
    except (OdigoError, EOFError):
        return True


class TestGarbageMessages(unittest.TestCase):
    def test_random_buffers(self):
        for _ in range(500):
            buf = bytes(RNG.randrange(256) for _ in range(RNG.randrange(80)))
            self.assertTrue(controlled(buf))

    def test_every_truncation_of_a_valid_login(self):
        for n in range(len(LOGIN)):
            self.assertTrue(controlled(LOGIN[:n]))

    def test_bit_flips_in_a_valid_login(self):
        for _ in range(300):
            buf = bytearray(LOGIN)
            buf[RNG.randrange(len(buf))] ^= 1 << RNG.randrange(8)
            self.assertTrue(controlled(bytes(buf)))

    def test_after_garbage_a_good_message_still_decodes(self):
        for _ in range(50):
            controlled(bytes(RNG.randrange(256) for _ in range(RNG.randrange(40))))
        self.assertEqual(parse(LOGIN).name, "Login")


class TestCompressedPayloads(unittest.TestCase):
    def test_random_payload_with_compressed_flag(self):
        for _ in range(100):
            buf = bytes(RNG.randrange(256) for _ in range(RNG.randrange(60)))
            self.assertTrue(controlled(header(5, compressed=True) + buf))

    def test_decompression_bomb_is_refused(self):
        bomb = header(5, compressed=True) + zlib.compress(b"A" * (transport.MAX_MESSAGE + 1))
        with self.assertRaises(OdigoError):
            parse(bomb)

    def test_valid_compressed_login_passes(self):
        self.assertEqual(parse(message(5, LOGIN[SIZE:], compress=True)).name, "Login")


class TestFrames(unittest.TestCase):
    def test_random_persistent_frames(self):
        for _ in range(300):
            buf = bytes(RNG.randrange(256) for _ in range(RNG.randrange(30)))
            try:
                transport.read_persistent_frame(io.BytesIO(buf))
            except (OdigoError, EOFError):
                pass

    def test_declared_length_past_buffer(self):
        frame = b"\x4f" + u16(1) + u16(500) + b"short"
        with self.assertRaises(EOFError):
            transport.read_persistent_frame(io.BytesIO(frame))

    def test_oversized_frame_is_refused(self):
        frame = b"\x4f" + u16(1) + u16(transport.MAX_FRAME) + b"x" * 100
        with self.assertRaises(OdigoError):
            transport.read_persistent_frame(io.BytesIO(frame))

    def test_random_http_posts(self):
        for _ in range(200):
            buf = bytes(RNG.randrange(256) for _ in range(RNG.randrange(120)))
            try:
                transport.read_http_post(io.BytesIO(buf))
            except (OdigoError, EOFError):
                pass

    def test_huge_content_length_is_refused(self):
        post = b"POST / HTTP/1.0\r\nContent-length: 99999999\r\n\r\nbody"
        with self.assertRaises(OdigoError):
            transport.read_http_post(io.BytesIO(post))


class TestFragments(unittest.TestCase):
    def test_all_orders_of_a_20_fragment_message(self):
        body = b"hello fragments"
        for _ in range(20):
            r = transport.Reassembler()
            order = list(range(1, 21))
            RNG.shuffle(order)
            out = None
            for seq in order:
                h = Header.parse(header(5, msg_id=7, seq=seq, total=20))
                out = r.add(h, body if seq == 20 else b"part%d;" % seq)
            self.assertTrue(out is None or out.endswith(body))

    def test_fragment_numbers_over_20_are_rejected(self):
        with self.assertRaises(OdigoError):
            Header.parse(header(5, seq=21, total=21))

    def test_many_interleaved_partial_messages(self):
        r = transport.Reassembler()
        for msg_id in range(50):  # 50 half-finished messages, never completed
            r.add(Header.parse(header(5, msg_id=msg_id, seq=1, total=2)), b"half")
        h = Header.parse(header(5, msg_id=7, seq=2, total=2))
        self.assertEqual(r.add(h, b"done"), b"halfdone")


if __name__ == "__main__":
    unittest.main()
