import io
import socket
import threading
import time
import unittest
import zlib

from odigo_server import Connection, DecodeError, FramingError, Header, OdigoServer
from odigo_server.transport import MAX_MESSAGE, Reassembler, decompress, read_http_post, read_persistent_frame
from tests.wire import *

KEEPALIVE = UPDATE + u32(11) + u32(22) + u32(33)


class TestFraming(unittest.TestCase):
    def test_persistent_frames_back_to_back(self):
        stream = io.BufferedReader(io.BytesIO(persistent_frame(b"one") + persistent_frame(b"two")))
        self.assertEqual([read_persistent_frame(stream), read_persistent_frame(stream)],
                         [b"one", b"two"])
        with self.assertRaises(EOFError):
            read_persistent_frame(stream)

    def test_persistent_rejects_oversize_and_truncation(self):
        with self.assertRaises(FramingError):
            read_persistent_frame(io.BytesIO(b"\x4f" + u16(1) + u16(0x2000)))
        with self.assertRaises(EOFError):
            read_persistent_frame(io.BytesIO(persistent_frame(b"abcdef")[:-2]))

    def test_http_post_with_mixed_line_endings(self):
        stream = io.BytesIO(http_post(b"payload") + http_post(b"again"))
        self.assertEqual([read_http_post(stream), read_http_post(stream)], [b"payload", b"again"])

    def test_http_post_needs_content_length(self):
        with self.assertRaises(FramingError):
            read_http_post(io.BytesIO(b"POST / HTTP/1.0\r\nHost: x\r\n\r\n"))


class TestLimits(unittest.TestCase):
    def test_huge_http_content_length_is_refused(self):
        with self.assertRaises(FramingError):
            read_http_post(io.BytesIO(b"POST / HTTP/1.0\r\nContent-length: 99999999999\r\n\r\n"))

    def test_zlib_bomb_is_refused(self):
        bomb = zlib.compress(bytes(2 * MAX_MESSAGE))
        with self.assertRaises(DecodeError):
            decompress(Header.parse(header(27, compressed=True)), bomb)

    def test_sending_to_a_closed_connection_is_not_an_error(self):
        class Gone:
            def write(self, data):
                raise BrokenPipeError
        conn = object.__new__(Connection)
        conn.peer, conn.transport, conn.write_lock, conn.wfile = "x", "persistent TCP", threading.Lock(), Gone()
        conn.send(b"data")


class TestReassembler(unittest.TestCase):
    def test_fragments_arrive_out_of_order(self):
        r, parse = Reassembler(), lambda seq: Header.parse(header(27, msg_id=5, seq=seq, total=3))
        self.assertIsNone(r.add(parse(2), b"C"))
        self.assertIsNone(r.add(parse(0), b"A"))
        self.assertEqual(r.add(parse(1), b"B"), b"ABC")

    def test_single_fragment_passes_through(self):
        self.assertEqual(Reassembler().add(Header.parse(header(27)), b"x"), b"x")


class ServerCase(unittest.TestCase):
    """A real OdigoServer on an ephemeral port; messages and errors are collected."""

    def setUp(self):
        self.messages, self.errors = [], []
        self.changed = threading.Event()  # set whenever a message or error arrives
        self.server = OdigoServer(
            ("127.0.0.1", 0),
            lambda m, c: (self.messages.append((m, c)), self.changed.set()),
            lambda e, c: (self.errors.append(e), self.changed.set()))
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.server.timeout = 0.05

    def send(self, *chunks, expect=1):
        """Send the chunks, then wait until `expect` messages/errors arrived."""
        with socket.create_connection(self.server.server_address, timeout=5) as s:
            for chunk in chunks:
                s.sendall(chunk)
            deadline = time.monotonic() + 5
            while len(self.messages) + len(self.errors) < expect:
                if time.monotonic() > deadline:
                    self.fail("nothing arrived")
                self.changed.wait(0.05)
                self.changed.clear()  # wait for the next arrival, not the one already counted


class TestServer(ServerCase):
    def test_persistent_transport(self):
        self.send(persistent_frame(message(27, KEEPALIVE)))
        message_, conn = self.messages[0]
        self.assertEqual((message_.name, message_.f_78, conn.transport),
                         ("KeepAlive", 33, "persistent TCP"))

    def test_http_transport_with_zlib(self):
        self.send(http_post(message(27, KEEPALIVE, compress=True)))
        self.assertEqual((self.messages[0][0].f_70, self.messages[0][1].transport),
                         (11, "HTTP tunnel"))

    def test_fragmented_message_is_delivered_once_complete(self):
        self.send(persistent_frame(message(27, KEEPALIVE[:10], msg_id=3, seq=0, total=2)),
                  persistent_frame(message(27, KEEPALIVE[10:], msg_id=3, seq=1, total=2)))
        self.assertEqual(self.messages[0][0].f_74, 22)

    def test_several_messages_on_one_connection(self):
        self.send(persistent_frame(message(6, UPDATE, msg_id=1)),
                  persistent_frame(message(27, KEEPALIVE, msg_id=2)), expect=2)
        self.assertEqual([m.name for m, _ in self.messages], ["Logout", "KeepAlive"])

    def test_unknown_transport_is_reported(self):
        self.send(b"\x00\x01garbage")
        self.assertIsInstance(self.errors[0], FramingError)

    def test_undecodable_message_is_reported_and_logged(self):
        with self.assertLogs("odigo_server", "WARNING"):
            self.send(persistent_frame(message(27, b"\x00")))
        self.assertEqual(len(self.errors), 1)

    def test_connection_is_logged(self):
        with self.assertLogs("odigo_server", "INFO") as logs:
            self.send(persistent_frame(message(27, KEEPALIVE)))
            self.server.shutdown()
        text = "\n".join(logs.output)
        self.assertIn("transport: persistent TCP", text)
        self.assertIn("KeepAlive (opcode 27)", text)


if __name__ == "__main__":
    unittest.main()
