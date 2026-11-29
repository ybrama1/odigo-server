import socket
import struct
import threading
import unittest

from odigo_server import OdigoServer
from odigo_server.handlers import Handlers
from odigo_server.store import Store
from tests.test_decode import instant
from tests.wire import *

def profile(user_id, nickname, online):
    """Expected wire bytes of a GetUser answer, in the client's Decode order."""
    return (u64(user_id) + u32(0) + u16(0) + str8(nickname) + str8("") + u16(0) + u8(0) * 3
            + u8(0) + u8(0) * 3 + u64(0) + u8(0) * 4 + flag(0) * 3 + u16(0) + flag(0) + u8(0)
            + flag(0) + flag(online) + u16(0) + flag(0) * 2)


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


# Captured from the real client (opcode 36, msg_id 0x6b41), see docs/TROUBLESHOOTING.md
REAL_AUTH_REQUEST = bytes.fromhex(
    "00 24 43 00 00 6b 41 00 01 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 c5 2d 97 3d 1a aa 90 bb 4f b6 6d a3 5b f1 38 c6 04 15 02")


def encrypt_like_the_client(public_blob, secret):
    """PKCS#1 v1.5 type 2 with the public key, as CCryptoRsa::EncryptPublicImpl does."""
    exponent = int.from_bytes(public_blob[2:130], "big")
    modulus = int.from_bytes(public_blob[130:], "big")
    padding = bytes(range(1, 128 - 3 - len(secret) + 1))
    block = b"\0\2" + padding + b"\0" + secret
    return pow(int.from_bytes(block, "big"), exponent, modulus).to_bytes(128, "big")


class Client:
    """A bare-bones client over a real socket, decoding answers by hand."""

    def __init__(self, test):
        self.sock = socket.create_connection(test.server.server_address, timeout=5)
        test.addCleanup(self.sock.close)
        self.stream, self.test = self.sock.makefile("rb"), test

    def close(self):
        self.stream.close()
        self.sock.close()

    def read(self):
        """The next message from the server -> (opcode, body)."""
        magic, extra, length = struct.unpack(">BHH", self.stream.read(5))
        self.test.assertEqual((magic, extra), (0x4F, 0))
        answer = self.stream.read(length)
        opcode, type_, _, seq, total = struct.unpack(">HBIHH", answer[:11])
        self.test.assertIn(type_, (0x43, 2))  # 2 = ACK
        self.test.assertEqual((seq, total), (1, 1))
        return opcode, answer[11:]

    def call(self, buffer):
        self.sock.sendall(persistent_frame(buffer))
        return self.read()

    def send(self, buffer):
        self.sock.sendall(persistent_frame(buffer))

    def register(self, password=b"pw"):
        _, body = self.call(registration(password))
        return struct.unpack(">QQB", body[4:])[1]

    def login(self, user_id, password=b"pw"):
        return self.call(login(user_id, password))


def note(user_id, online):
    """Expected wire bytes of one friend notification record."""
    return u8(22) + u64(user_id) + u8(online) + u32(0) + u16(0) * 3 + u8(0) * 3


class TestServer(unittest.TestCase):
    """Real sockets against the real handlers."""

    def setUp(self):
        self.handlers = handlers = Handlers(Store())
        self.server = OdigoServer(("127.0.0.1", 0), handlers, on_disconnect=handlers.disconnect)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_register_then_login_then_keepalive(self):
        c = Client(self)
        opcode, body = c.call(registration(b"pw"))
        reg_id, user_id, status = struct.unpack(">QQB", body[4:])
        self.assertEqual((opcode, body[:4], status, reg_id, user_id),
                         (135, u32(1), 1, 100000, 100000))

        opcode, body = c.login(user_id)
        self.assertEqual((opcode, body[4]), (133, 1))

        opcode, body = c.call(message(27, u64(user_id) + u16(7) + u64(0) + u32(0) * 3, msg_id=3))
        self.assertEqual((opcode, body), (155, u32(3) + u32(0) * 2))

    def test_auth_request_is_answered_with_a_key_that_decrypts_what_the_client_sends(self):
        client = Client(self)
        opcode, body = client.call(REAL_AUTH_REQUEST)
        self.assertEqual(opcode, 164)
        response_to, challenge, length = struct.unpack(">IBH", body[:7])
        self.assertEqual((response_to, challenge, length), (0x6B41, 2, 258))
        key = body[7:]
        self.assertEqual(key[:2], b"\x04\x00")  # 1024 bits
        secret = b"Rsecret"
        self.assertEqual(self.handlers.key.decrypt(encrypt_like_the_client(key, secret)), secret)

    def test_wrong_password_is_refused(self):
        c = Client(self)
        user_id = c.register()
        self.assertEqual(c.login(user_id, b"nope")[1][4], 2)

    def test_friends_see_each_other_come_and_go(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()
        b.login(b_id)
        # B lists A as a friend; A is offline
        opcode, body = b.call(message(29, u64(b_id) + u16(7) + u64(0) + u16(1) + u64(a_id), msg_id=5))
        self.assertEqual(opcode, 157)
        self.assertEqual(body[8:], u8(1) + u64(a_id) + u8(0) + u32(0) + u16(0) + flag(0) * 2)
        # A logs in: B gets a push saying A is online
        a.login(a_id)
        opcode, body = b.read()
        self.assertEqual((opcode, body), (177, u32(0) + u16(0) + u8(0) + u16(1) + note(a_id, 1)))
        # A hangs up: B is told
        a.close()
        opcode, body = b.read()
        self.assertEqual((opcode, body[-23:]), (177, note(a_id, 0)))

    def test_check_buddy_and_add_friend(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()
        b.login(b_id)
        opcode, body = a.call(message(22, u64(a_id) + u16(7) + u8(9) + u64(b_id), msg_id=4))
        self.assertEqual((opcode, body), (150, u32(4) + u16(0) + u8(9) + u16(1) + note(b_id, 1)))
        a.login(a_id)
        add = u64(a_id) + u16(7) + u64(0) + u16(0) + u8(0) + u64(b_id) + u8(0) + u8(0) + str16("") + u8(0)
        opcode, body = a.call(message(45, add, msg_id=6))
        self.assertEqual((opcode, body), (173, u32(6) + u16(0) + note(b_id, 1)))
        b.close()  # A now has B as a friend, so A is told
        self.assertEqual(a.read()[1][-23:], note(b_id, 0))

    def test_instant_message_is_relayed_and_acked(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()
        a.login(a_id), b.login(b_id)
        body = instant(text="shalom", target=b_id)
        opcode, ack = a.call(message(41, body, msg_id=8))
        self.assertEqual((opcode, ack), (41, u32(8) + u32(0)))
        self.assertEqual(b.read(), (41, body))

    def test_offline_message_is_stored_and_delivered_at_next_keepalive(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()
        a.login(a_id)
        upd = lambda uid: u64(uid) + u16(7) + u64(0)
        self.assertEqual(a.call(message(33, upd(a_id) + u64(b_id) + u32(1234) + blob16(b"hi"), msg_id=9)),
                         (33, u32(9) + u32(0)))
        b.login(b_id)
        keepalive = lambda seen, id_: message(27, upd(b_id) + u32(seen) + u32(0) * 2, msg_id=id_)
        self.assertEqual(b.call(keepalive(0, 10)), (155, u32(10) + u32(1) + u32(1)))
        self.assertEqual(b.call(message(32, upd(b_id) + u32(1), msg_id=11)),
                         (160, u32(11) + u32(1) + u32(1234) + blob16(b"hi")))
        self.assertEqual(b.call(keepalive(1, 12)), (155, u32(12) + u32(0) * 2))

    def test_get_user(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()  # both named "Dana" by the registration helper
        b.login(b_id)
        ask = lambda target, id_: message(25, u64(a_id) + u16(7) + u64(target) + flag(0), msg_id=id_)
        self.assertEqual(a.call(ask(b_id, 20)), (153, u32(20) + profile(b_id, "Dana", 1)))
        self.assertEqual(a.call(ask(999, 21)), (153, u32(21)))  # no such user: empty body

    def test_net_details_says_whether_the_user_is_online(self):
        a = Client(self)
        a_id = a.register()
        opcode, body = a.call(message(31, u64(a_id) + u16(7), msg_id=22))
        self.assertEqual((opcode, body[:4], body[10:12]), (159, u32(22), b"\x00\x00"))
