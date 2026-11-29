import os
import socket
import struct
import tempfile
import threading
import unittest

from odigo_server import OdigoServer
from odigo_server.auth import login_hash
from odigo_server.handlers import Handlers
from odigo_server.store import Store
from odigo_server import bot
from tests.test_decode import decode, instant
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
    def test_ids_start_at_the_floor(self):
        """After a database reset the client still knows the old ids, so new ones must be higher."""
        store = Store(first_user_id=5000)
        self.assertEqual(store.add_user(b"x"), 5000)
        self.assertEqual(store.add_user(b"x"), 5001)

    def test_users_get_increasing_ids_and_their_password_is_kept(self):
        store = Store()
        a, b = store.add_user(b"x"), store.add_user(b"y", "Dana")
        self.assertEqual((a, b), (100000, 100001))
        self.assertEqual((store.get_password(a), store.get_password(999)), (b"x", None))

    @unittest.skipUnless(os.name == "posix", "file modes are a POSIX thing")
    def test_database_file_is_private(self):
        with tempfile.TemporaryDirectory() as folder:
            Store(os.path.join(folder, "odigo.db"))
            self.assertEqual(os.stat(os.path.join(folder, "odigo.db")).st_mode & 0o077, 0)


class TestSessions(unittest.TestCase):
    def test_closing_an_old_connection_keeps_the_user_online_on_the_new_one(self):
        """The real client logs in on one connection and reconnects on another."""
        class Conn:
            user_id = None
            push = lambda self, make: None
        handlers, old, new = Handlers(Store()), Conn(), Conn()
        handlers._sign_in(5, old), handlers._sign_in(5, new)
        handlers.disconnect(old)
        self.assertIs(handlers.online[5], new)
        handlers.disconnect(new)
        self.assertNotIn(5, handlers.online)


# Captured from the real client (opcode 36, msg_id 0x6b41), see docs/TROUBLESHOOTING.md
REAL_AUTH_REQUEST = bytes.fromhex(
    "00 24 43 00 00 6b 41 00 01 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 c5 2d 97 3d 1a aa 90 bb 4f b6 6d a3 5b f1 38 c6 04 15 02")


# The Registration the real client sent after our key: note the extra block after the opcode
REAL_REGISTRATION = bytes.fromhex(
    "00 07 18 46 6b 6f 6e 2b 5a 6b 6f 4e 74 52 56 53 7a 69 39 31 45 35 4c 47 41 3d 3d 5b fa ac 96 f6 bd 2b 89 40 65 ac fc 28 c0 67 91 00 00 00 00 00 00 4e a5 43 00 00 6b 46 00 01 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 5b fa ac 96 f6 bd 2b 89 40 65 ac fc 28 c0 67 91 82 01 80 a1 e4 d5 70 03 43 99 96 07 d1 a4 f0 7d b6 cc 9d 33 f1 f8 cd 64 12 60 27 1e c2 47 d9 ca ca 46 f5 0b 15 79 1f 0a 0c e3 de 61 86 e0 fa a4 f3 67 14 de 69 ab 60 97 1f ed a4 03 b9 13 a9 08 19 b0 2c 11 91 77 da cf 00 94 23 88 fd a5 aa 56 52 f2 4c 61 3d 02 07 6a 9c 64 22 cb 37 b6 90 05 4a f8 cb 73 78 70 4c 0a a1 01 48 9e 44 be 63 69 f4 8c 9d 77 ae ca cb 1e 21 cd 88 2d 82 94 e6 30 d5 ae 00 08 74 65 73 74 4e 61 6d 65 00 00 00 03 01 00 00 00 17 84 4e bb 00 00 00 00 00 00 01 01 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00 00 0a 00 00 00 00 00 00 00 00 00 00 00 01 04 15")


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


class TestSearch(unittest.TestCase):
    def test_terms_are_case_insensitive_prefixes_unless_exact(self):
        store = Store()
        for first, last in (("Dana", "Levi"), ("Danny", "Bar"), ("Noa", "Levi")):
            store.add_user(b"x", first, last)
        names = lambda **kw: [r[1] for r in store.search(**kw)[0]]
        self.assertEqual(names(nick="dan"), ["Dana", "Danny"])
        self.assertEqual(names(nick="dan", exact=True), [])
        self.assertEqual(names(first="Dana", last="levi"), ["Dana"])
        page, more = store.search(limit=2)
        self.assertEqual((len(page), more), (2, True))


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

    def test_the_real_registration_with_its_extra_header_block_is_accepted(self):
        opcode, body = Client(self).call(REAL_REGISTRATION)
        self.assertEqual(opcode, 135)
        response_to, _, user_id, status = struct.unpack(">IQQB", body)
        self.assertEqual((response_to, user_id, status), (0x6B46, 100000, 1))
        self.assertEqual(self.handlers.store.get_user(100000), ("testName", ""))

    def test_registration_stores_the_login_hash_not_the_secret(self):
        key = self.handlers.key.public_blob()
        client = Client(self)
        secret = b"Rhunter2"
        _, body = client.call(message(7, auth(0, b"\x01\x80" + encrypt_like_the_client(key, secret))
                                      + DEMOGRAPHICS + b"x", msg_id=1))
        stored = self.handlers.store.get_password(100000)
        self.assertEqual(stored, login_hash(b"hunter2", key))
        self.assertNotIn(b"hunter2", stored)

    def test_wrong_password_is_refused(self):
        c = Client(self)
        user_id = c.register()
        self.assertEqual(c.login(user_id, b"nope")[1][4], 3)

    def test_login_hash_matches_the_one_the_real_client_sent(self):
        # from the real log: password "testPass" (registered as "RtestPass"), our key starts 04 00 00 00
        self.assertEqual(login_hash(b"testPass", b"\x04\x00\x00\x00" + bytes(254)).hex(),
                         "e8b80ef3356ebba5d157183581dee069")

    def test_real_client_login_hash_is_checked_against_the_stored_secret(self):
        c = Client(self)
        user_id = c.register(b"RtestPass")
        hashed = lambda pw: b"\x01\x10" + login_hash(pw, self.handlers.key.public_blob())
        self.assertEqual(c.login(user_id, hashed(b"testPass"))[1][4], 1)
        self.assertEqual(c.login(user_id, hashed(b"wrong"))[1][4], 3)
        self.assertEqual(c.login(999, hashed(b"testPass"))[1][4], 3)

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

    def test_bot_is_online_found_in_search_and_answers_messages(self):
        a = Client(self)
        a_id = a.register()
        a.login(a_id)
        self.assertEqual(a.call(message(22, u64(a_id) + u16(7) + u8(9) + u64(bot.BOT_ID), msg_id=4))[1][-23:],
                         note(bot.BOT_ID, 1))
        self.assertEqual(self.handlers.store.search(nick="Odigo")[0][0][0], bot.BOT_ID)
        opcode, ack = a.call(message(41, instant(text="hi bot", target=bot.BOT_ID), msg_id=5))
        self.assertEqual((opcode, ack), (41, u32(5) + u32(0)))
        opcode, body = a.read()
        reply = decode(41, body)  # the reply decodes like any relayed text message
        self.assertEqual((opcode, reply.name, reply.text, reply.target_user_id, reply.partner_details["user_id"]),
                         (41, "InstantMessage:Instant", bot.answer("hi bot"), a_id, bot.BOT_ID))
        self.assertEqual(reply.unparsed, b"")

    def test_add_friend_request_to_the_bot_is_acked(self):
        """The real client's "hello" to the bot was an add-friend request that we could not decode."""
        from tests.test_decode import REAL_ADD_FRIEND
        a = Client(self)
        self.assertEqual(a.call(message(41, REAL_ADD_FRIEND, msg_id=0x3673)), (41, u32(0x3673) + u32(0)))

    def test_nobody_can_log_in_as_the_bot(self):
        self.assertFalse(self.handlers._password_ok(bot.BOT_ID, b""))

    def test_the_bot_answers_a_connection_that_has_not_logged_in(self):
        a = Client(self)
        opcode, _ = a.call(message(41, instant(text="hi", target=bot.BOT_ID), msg_id=5))
        opcode, body = a.read()
        self.assertEqual(decode(41, body).target_user_id, 555)  # origin_user_id inside the message

    def test_a_failing_handler_does_not_drop_the_connection(self):
        a = Client(self)
        a_id = a.register()
        self.handlers.on_KeepAlive = lambda m, conn: 1 / 0
        a.send(message(27, u64(a_id) + u16(7) + u64(0) + u32(0) * 3, msg_id=60))
        self.assertEqual(a.call(message(31, u64(a_id) + u16(7) + u64(0), msg_id=61))[0], 159)

    def test_offline_message_is_stored_and_delivered_at_next_keepalive(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()
        a.login(a_id)
        upd = lambda uid: u64(uid) + u16(7) + u64(0)
        self.assertEqual(a.call(message(33, upd(a_id) + u64(b_id) + u32(1234) + blob16(b"hi"), msg_id=9)),
                         (161, u32(9) + u32(0)))  # response opcode 33 + 128: the client's outbox waits for it
        b.login(b_id)
        keepalive = lambda seen, id_: message(27, upd(b_id) + u32(seen) + u32(0) * 2, msg_id=id_)
        self.assertEqual(b.call(keepalive(0, 10)), (155, u32(10) + u32(1) + u32(1)))
        self.assertEqual(b.call(message(32, upd(b_id) + u32(1), msg_id=11)),
                         (160, u32(11) + u32(1) + u32(1234) + blob16(b"hi")))
        self.assertEqual(b.call(keepalive(1, 12)), (155, u32(12) + u32(0) * 2))

    def test_get_offline_with_nothing_stored_gets_an_empty_message(self):
        a = Client(self)
        a_id = a.register()
        upd = u64(a_id) + u16(7) + u64(0)
        self.assertEqual(a.call(message(32, upd + u32(0), msg_id=30)),
                         (160, u32(30) + u32(0) + u32(0) + blob16(b"")))

    def test_chat_partners_query_lists_the_other_users_and_the_bot_with_their_online_state(self):
        def partner(user_id, name, online):
            record = (u64(user_id) + u16(0) + u32(0) + u16(0) * 3 + u8(0) * 3 + u16(0)
                      + u8(len(name)) + name + u8(0) + u8(2 * online) + u8(0) + u16(0) + u8(0))
            return u16(len(record) + 2) + record

        a, b = Client(self), Client(self)
        a_id, b_id = a.register(), b.register()
        b.login(b_id)
        opcode, body = a.call(message(11, u64(a_id) + u16(0) + b"\x00" * 60, msg_id=36))
        self.assertEqual((opcode, body), (139, u32(36) + u16(0) * 2 + u8(0) + u16(0) + u8(2)
                                          + partner(bot.BOT_ID, b"Odigo Bot", True)
                                          + partner(b_id, b"Dana", True)))

    def test_reconnect_signs_the_user_in_and_is_acked(self):
        a, b = Client(self), Client(self)
        a_id, b_id = a.register(b"RtestPass"), b.register()
        hashed = b"\x01\x10" + login_hash(b"testPass", self.handlers.key.public_blob())
        opcode, body = a.call(message(37, auth(a_id, hashed) + flag(0) + u16(0) + u16(0) + flag(0), msg_id=37))
        self.assertEqual((opcode, body), (165, u32(37) + u32(0)))
        self.assertIn(a_id, self.handlers.online)

    def test_small_answers_for_ads_plugins_and_new_friends(self):
        a = Client(self)
        a_id = a.register()
        upd = u64(a_id) + u16(7) + u64(0)
        self.assertEqual(a.call(message(65, upd + u16(0) + u16(0), msg_id=38)), (193, u32(38) + u16(0) * 2))
        self.assertEqual(a.call(message(48, u64(a_id) + u16(7) + u16(0) + u8(0) + u16(0), msg_id=39)),
                         (176, u32(39) + u16(0) * 2))
        self.assertEqual(a.call(message(34, upd + u16(0), msg_id=40))[0], 162)

    def test_special_search_finds_users_by_nickname_prefix(self):
        a = Client(self)
        a_id = a.register()  # named "Dana"
        a.register(), self.handlers.store.add_user(b"x", "Noa", "Bar")
        search = lambda nick, id_: message(
            35, u64(a_id) + u16(7) + u64(0) + str16("") + str16("") + str16(nick) + str16("")
            + u16(0) + flag(0), msg_id=id_)
        opcode, body = a.call(search("dan", 32))
        record = lambda uid, first, last: (u16(0) + u64(uid) + flag(0) + str16(first) + str16(first)
                                           + str16(last) + str16("") + u8(0) * 2 + u64(0))
        self.assertEqual((opcode, body), (163, u32(32) + flag(0) + u8(0) + u16(2)
                         + record(100000, "Dana", "Levi") + record(100001, "Dana", "Levi")))
        self.assertEqual(a.call(search("zzz", 33))[1], u32(33) + flag(0) + u8(0) + u16(0))

    def test_search_start_record_counts_from_one(self):
        """The real client asks for record 1 first; that must not skip the first match (the bot)."""
        a = Client(self)
        a_id = a.register()
        body = (u64(a_id) + u16(7) + u64(0) + str16("") + str16("") + str16("Odigo bot")
                + str16("") + u32(1) + flag(0))
        self.assertIn(b"Odigo Bot", a.call(message(35, body, msg_id=50))[1])

    def test_graph_queries_get_an_empty_answer(self):
        a = Client(self)
        a_id = a.register()
        upd = u64(a_id) + u16(7) + u64(0)
        for request, response in ((18, 146), (10, 138)):
            self.assertEqual(a.call(message(request, upd + b"\0" * 40, msg_id=51)),
                             (response, u32(51) + u8(0) + u16(0) + u8(0) + u8(0)))

    def test_chat_mode_update_is_not_answered(self):
        a = Client(self)
        a_id = a.register()
        a.send(message(12, u64(a_id) + u16(7) + u64(0) + u8(0) + u8(1) + u8(1) + u64(a_id) + u8(1), msg_id=34))
        self.assertEqual(a.call(message(31, u64(a_id) + u16(7), msg_id=35))[1][:4], u32(35))

    def test_picture_request_by_http_get_gets_a_404(self):
        sock = socket.create_connection(self.server.server_address, timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(b"GET /odigo/image/1.gif HTTP/1.0\r\n\r\n")
        self.assertTrue(sock.makefile("rb").readline().startswith(b"HTTP/1.0 404"))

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
