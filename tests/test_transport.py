"""Persistent-TCP transport (the client's default direct connection),
transport auto-detection and connection-level logging.
"""

import io
import socket
import threading
import time
import unittest

from odigo_server.exceptions import FramingError
from odigo_server.messages import session
from odigo_server.receiver import (
    OdigoConnection,
    OdigoServer,
    read_persistent_frame,
)
from tests import helpers
from tests.test_receiver import _Collector, keepalive_wire


class TestPersistentFrame(unittest.TestCase):
    def test_roundtrip(self):
        body = b"hello"
        ftype, a, got = read_persistent_frame(io.BytesIO(helpers.persistent_frame(body)))
        self.assertEqual((ftype, a, got), (0x4F, 1, body))

    def test_eof_before_frame(self):
        with self.assertRaises(EOFError):
            read_persistent_frame(io.BytesIO(b""))

    def test_truncated_body(self):
        frame = helpers.persistent_frame(b"abcdef")[:-2]
        with self.assertRaises(EOFError):
            read_persistent_frame(io.BytesIO(frame))

    def test_oversized_frame_rejected(self):
        frame = b"\x4f\x00\x01" + (0x2000).to_bytes(2, "big")
        with self.assertRaises(FramingError):
            read_persistent_frame(io.BytesIO(frame))


class TestAutoDetect(unittest.TestCase):
    def _run(self, raw: bytes, expect_messages: int):
        c = _Collector()
        left, right = socket.socketpair()
        conn = OdigoConnection(right, c.on_message, c.on_error)
        t = threading.Thread(target=conn.serve_forever, daemon=True)
        t.start()
        left.sendall(raw)
        deadline = time.time() + 5
        while len(c.messages) < expect_messages and time.time() < deadline:
            time.sleep(0.01)
        left.close()
        t.join(timeout=5)
        return c, conn

    def test_persistent_single_message(self):
        raw = helpers.persistent_frame(keepalive_wire())
        c, conn = self._run(raw, 1)
        self.assertEqual(conn.transport, "persistent")
        self.assertIsInstance(c.messages[0], session.CNwKeepAliveMessage)

    def test_persistent_two_messages_in_one_segment(self):
        raw = b"".join(helpers.persistent_frame(keepalive_wire(msg_id=i)) for i in (7, 8))
        c, _ = self._run(raw, 2)
        self.assertEqual([m.header.msg_id for m in c.messages], [7, 8])

    def test_persistent_compressed(self):
        raw = helpers.persistent_frame(keepalive_wire(compressed=True))
        c, _ = self._run(raw, 1)
        self.assertIsInstance(c.messages[0], session.CNwKeepAliveMessage)

    def test_http_still_detected(self):
        c, conn = self._run(helpers.http_post(keepalive_wire()), 1)
        self.assertEqual(conn.transport, "http")
        self.assertEqual(len(c.messages), 1)

    def test_unknown_transport_is_reported_not_silent(self):
        c, conn = self._run(b"\x00\x01garbage", 0)
        self.assertIsNone(conn.transport)
        self.assertEqual(len(c.errors), 1)
        self.assertIsInstance(c.errors[0], FramingError)

    def test_undecodable_message_reaches_error_callback(self):
        raw = helpers.persistent_frame(b"\x00" * 3)  # shorter than the header
        c, _ = self._run(raw, 0)
        for _ in range(100):
            if c.errors:
                break
            time.sleep(0.01)
        self.assertEqual(len(c.errors), 1)

    def test_connection_logging(self):
        with self.assertLogs("odigo_server", level="INFO") as logs:
            self._run(helpers.persistent_frame(keepalive_wire()), 1)
        text = "\n".join(logs.output)
        self.assertIn("connected", text)
        self.assertIn("persistent TCP framing", text)
        self.assertIn("opcode=27", text)
        self.assertIn("disconnected", text)


class TestServerPersistentEndToEnd(unittest.TestCase):
    def test_login_over_persistent_tcp(self):
        c = _Collector()
        server = OdigoServer(("127.0.0.1", 0), c.on_message, c.on_error)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            wire = helpers.header(5) + helpers.login_body()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(helpers.persistent_frame(wire))
                self.assertTrue(c.done.wait(timeout=5))
            msg = c.messages[0]
            self.assertIsInstance(msg, session.CNwLoginMessage)
            self.assertEqual(msg.user_id, 123456)
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
