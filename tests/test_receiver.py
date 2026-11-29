"""Integration tests: HTTP tunnel framing, zlib compression, fragment
reassembly, and the socket server end to end.
"""

import socket
import threading
import unittest
import zlib

from odigo_server.header import MessageHeader
from odigo_server.messages import session
from odigo_server.receiver import (
    FragmentReassembler,
    OdigoConnection,
    OdigoServer,
    decode_wire_message,
)
from tests import helpers


def keepalive_wire(msg_id=1, compressed=False, **frag):
    body = helpers.keepalive_body()
    if compressed:
        body = zlib.compress(body)
    return helpers.header(opcodes_keepalive(), msg_id=msg_id,
                          compressed=compressed, **frag) + body


def opcodes_keepalive():
    return 27


class TestCompression(unittest.TestCase):
    def test_zlib_payload(self):
        wire = keepalive_wire(compressed=True)
        msg = decode_wire_message(wire)
        self.assertIsInstance(msg, session.CNwKeepAliveMessage)
        self.assertEqual((msg.f_70, msg.f_74, msg.f_78), (11, 22, 33))


class TestReassembly(unittest.TestCase):
    def test_two_fragments(self):
        body = helpers.keepalive_body()
        half = len(body) // 2
        r = FragmentReassembler()
        h1 = MessageHeader(opcode=27, type_ver=0x43, msg_id=99, seq=0,
                           total_seq=2)
        h2 = MessageHeader(opcode=27, type_ver=0x43, msg_id=99, seq=1,
                           total_seq=2)
        self.assertIsNone(r.feed(h1, body[:half]))
        self.assertEqual(r.feed(h2, body[half:]), body)

    def test_single_fragment_passthrough(self):
        r = FragmentReassembler()
        h = MessageHeader(opcode=27, type_ver=0x43, msg_id=1, seq=0,
                          total_seq=1)
        self.assertEqual(r.feed(h, b"abc"), b"abc")


class _Collector:
    def __init__(self):
        self.messages = []
        self.errors = []
        self.done = threading.Event()

    def on_message(self, msg, conn):
        self.messages.append(msg)
        self.done.set()

    def on_error(self, exc, conn):
        self.errors.append(exc)


class TestConnectionOverSocket(unittest.TestCase):
    def _run(self, payloads):
        """Feed raw bytes through a real OdigoConnection on a socketpair."""
        c = _Collector()
        left, right = socket.socketpair()
        conn = OdigoConnection(right, c.on_message, c.on_error)
        t = threading.Thread(target=conn.serve_forever, daemon=True)
        t.start()
        left.sendall(b"".join(payloads))
        self.assertTrue(c.done.wait(timeout=5), "no message arrived")
        left.close()
        t.join(timeout=5)
        return c

    def test_plain_post(self):
        wire = keepalive_wire()
        c = self._run([helpers.http_post(wire)])
        self.assertEqual(c.errors, [])
        self.assertEqual(len(c.messages), 1)
        msg = c.messages[0]
        self.assertIsInstance(msg, session.CNwKeepAliveMessage)
        self.assertEqual((msg.f_70, msg.f_74, msg.f_78), (11, 22, 33))

    def test_compressed_post(self):
        wire = keepalive_wire(compressed=True)
        c = self._run([helpers.http_post(wire)])
        self.assertEqual(len(c.messages), 1)
        self.assertIsInstance(c.messages[0], session.CNwKeepAliveMessage)

    def test_persistent_connection_multiple_posts(self):
        wires = [helpers.http_post(keepalive_wire(msg_id=i)) for i in (1, 2)]
        c = self._run(wires)
        self.assertGreaterEqual(len(c.messages), 1)  # done fires on first
        # both must arrive before the socket closes; wait for the second
        for _ in range(100):
            if len(c.messages) == 2:
                break
        self.assertEqual(len(c.messages), 2)
        ids = [m.header.msg_id for m in c.messages]
        self.assertEqual(ids, [1, 2])


class TestEndToEndServer(unittest.TestCase):
    def test_server_receives_login(self):
        c = _Collector()
        server = OdigoServer(("127.0.0.1", 0), c.on_message, c.on_error)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            wire = helpers.header(5) + helpers.login_body()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(helpers.http_post(wire, port=port))
            self.assertTrue(c.done.wait(timeout=5))
            msg = c.messages[0]
            self.assertIsInstance(msg, session.CNwLoginMessage)
            self.assertEqual(msg.user_id, 123456)
            self.assertEqual(msg.odigo_version, 0x414)
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
