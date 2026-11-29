import socket
import threading
import unittest

from odigo_server import OdigoServer, responses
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
        got = responses.reply(request(7), user_id=3, registration_id=4, status=1)
        self.assertEqual(got, header(135, seq=1, total=1) + u32(77) + u64(3) + u64(4) + u8(1))

    def test_framing(self):
        self.assertEqual(responses.persistent_frame(b"abc"), b"\x4f" + u16(0) + u16(3) + b"abc")
        self.assertEqual(responses.http_reply(b"abc"),
                         b"HTTP/1.0 200 OK\r\nContent-length: 3\r\n\r\nabc")

    def test_unknown_opcode_gets_no_minimal_reply(self):
        self.assertIsNone(responses.minimal_reply(request(1)))


class TestServerReplies(unittest.TestCase):
    def setUp(self):
        def answer(message, conn):
            conn.send(responses.minimal_reply(message))
        self.server = OdigoServer(("127.0.0.1", 0), answer)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, wrapped):
        with socket.create_connection(self.server.server_address, timeout=5) as s:
            s.sendall(wrapped)
            return s.makefile("rb").read(len(self.expected))

    def test_registration_over_persistent_tcp(self):
        buf = message(7, AUTH + b"\x00" * 200, msg_id=5)  # body content is irrelevant here
        reply = responses.reply(request(7, 5), status=1, user_id=1, registration_id=1)
        self.expected = responses.persistent_frame(reply)
        self.assertEqual(self.ask(persistent_frame(buf)), self.expected)

    def test_login_over_http(self):
        buf = message(5, AUTH + b"\x00" * 30, msg_id=6)
        reply = responses.reply(request(5, 6), status=1)
        self.expected = responses.http_reply(reply)
        self.assertEqual(self.ask(http_post(buf)), self.expected)
