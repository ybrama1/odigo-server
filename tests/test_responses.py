import unittest

from odigo_server import responses, transport
from odigo_server.decode import decode_message
from odigo_server.header import Header
from tests.wire import *


class Req:
    def __init__(self, opcode, msg_id):
        self.header = Header.parse(header(opcode, msg_id=msg_id))
        self.name = {5: "Login", 7: "Registration"}.get(opcode, "")


def request(opcode, msg_id=77):
    return Req(opcode, msg_id)


class TestEncoding(unittest.TestCase):
    def test_login_response_matches_the_wire_spec(self):
        got = responses.reply(request(5), msg_id=9, status=1, server_time=5, download_url="u",
                              rep_description=b"ab", irc_port=6667)
        want = (header(133, msg_id=9, seq=1, total=1) + u32(77) + u8(1) + u64(5) + u32(0) * 6
                + flag(0) * 2 + u16(0) + u16(1) + b"u" + u8(0) + flag(0) + blob8(b"ab")
                + u64(0) + u32(0) + u16(6667))
        self.assertEqual(got, want)

    def test_registration_response(self):
        got = responses.reply(request(7), 1, registration_id=3, user_id=4, status=1)
        self.assertEqual(got, header(135, seq=1, total=1) + u32(77) + u64(3) + u64(4) + u8(1))

    def test_keepalive_response(self):
        self.assertEqual(responses.reply(request(27), msg_id=2, last_offline=5),
                         header(155, msg_id=2, seq=1, total=1) + u32(77) + u32(0) + u32(5))

    def test_framing(self):
        self.assertEqual(transport.persistent_frame(b"abc"), b"\x4f" + u16(0) + u16(3) + b"abc")
        self.assertEqual(transport.http_reply(b"abc"),
                         b"HTTP/1.0 200 OK\r\nContent-length: 3\r\n\r\nabc")


class TestTextMessage(unittest.TestCase):
    def test_looks_like_a_real_client_message(self):
        from odigo_server.decode import decode_message
        from odigo_server.header import Header
        from odigo_server.responses import text_message
        raw = text_message(0x3EA9, dict(user_id=99999, nickname="Odigo Bot"), 1795984231, "hello")
        m = decode_message(Header.parse(raw[:11]), raw[11:])
        self.assertEqual((m.encryption_kind, m.origin_user_id, m.origin_message_id, m.f_s1, m.font["face"],
                          m.text, m.send_to_user_id), (1, 99999, 0x3EA9, 0x415, "Arial", "hello", 1795984231))
