import socket
import struct
import threading
import unittest

from odigo_server import OdigoServer
from odigo_server.handlers import Handlers
from odigo_server.store import Store
from tests.wire import *

DEMOGRAPHICS = (str8("Dana") + str8("Levi") + u8(30) + u8(0) + u8(0) + u8(0) + u8(2) + u64(0)
                + u8(0) * 3 + u16(0) + u8(0) + blob16(b"") + flag(0) * 3 + str16("") + flag(0) + u16(0))


def auth(user_id, password, update=0):
    return u64(user_id) + u16(7) + u64(update) + u64(0) + u64(0) + blob8(password)


def registration(password):
    return message(7, auth(0, password) + DEMOGRAPHICS + b"rsa", msg_id=1)


def login(user_id, password, msg_id=2):
    return message(5, auth(user_id, password) + b"\x00" * 30, msg_id=msg_id)


class TestStore(unittest.TestCase):
    def test_users_get_increasing_ids_and_passwords_are_checked(self):
        store = Store()
        a, b = store.add_user(b"x"), store.add_user(b"y", "Dana")
        self.assertEqual((a, b), (100000, 100001))
        self.assertTrue(store.check_password(a, b"x"))
        self.assertFalse(store.check_password(a, b"y"))
        self.assertFalse(store.check_password(999, b"x"))


class TestServer(unittest.TestCase):
    """A real socket against the real handlers, answers decoded by hand."""

    def setUp(self):
        self.server = OdigoServer(("127.0.0.1", 0), Handlers(Store()))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.sock = socket.create_connection(self.server.server_address, timeout=5)
        self.addCleanup(self.sock.close)
        self.stream = self.sock.makefile("rb")

    def call(self, buffer):
        """Send one persistent frame; return (opcode, body) of the answer."""
        self.sock.sendall(persistent_frame(buffer))
        magic, extra, length = struct.unpack(">BHH", self.stream.read(5))
        self.assertEqual((magic, extra), (0x4F, 0))
        answer = self.stream.read(length)
        opcode, type_, _, seq, total = struct.unpack(">HBIHH", answer[:11])
        self.assertEqual((type_, seq, total), (0x43, 1, 1))
        return opcode, answer[11:]

    def test_register_then_login_then_keepalive(self):
        opcode, body = self.call(registration(b"pw"))
        reg_id, user_id, status = struct.unpack(">QQB", body[4:])
        self.assertEqual((opcode, body[:4], status, reg_id, user_id),
                         (135, u32(1), 1, 100000, 100000))

        opcode, body = self.call(login(user_id, b"pw"))
        self.assertEqual((opcode, body[:4], body[4]), (133, u32(2), 1))

        opcode, body = self.call(message(27, u64(user_id) + u16(7) + u64(0) + u32(0) * 3, msg_id=3))
        self.assertEqual((opcode, body), (155, u32(3) + u32(0) * 2))

    def test_wrong_password_is_refused(self):
        _, body = self.call(registration(b"pw"))
        _, body = self.call(login(100000, b"nope"))
        self.assertEqual(body[4], 2)
