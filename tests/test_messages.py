"""Unit tests for message construction from wire bytes."""

import unittest

from odigo_server import opcodes
from odigo_server.header import MessageHeader
from odigo_server.messages import friends, instant, queries, session
from odigo_server.messages.base import (
    CNwAckMessage,
    CNwIsAliveMessage,
    CNwNackMessage,
    CNwUnknownMessage,
)
from odigo_server.registry import decode_message
from tests import helpers


def make(cls, body: bytes, opcode=None, type_ver=0x43):
    h = MessageHeader(opcode=opcode if opcode is not None else cls.opcode,
                      type_ver=type_ver, msg_id=1, seq=0, total_seq=0)
    return decode_message(h, body)


class TestLogin(unittest.TestCase):
    def test_login_fields(self):
        msg = make(session.CNwLoginMessage, helpers.login_body())
        self.assertEqual(msg.user_id, 123456)
        self.assertEqual(msg.brand_id, 7)
        self.assertEqual(msg.update_id, 42)
        self.assertEqual(msg.auth_field_80, 0xAAAA)
        self.assertEqual(msg.auth_field_78, 0xBBBB)
        self.assertEqual(msg.password, b"s3cret")
        self.assertEqual(msg.odigo_version, 0x414)
        self.assertEqual(msg.update_num, 1000)
        self.assertEqual(msg.chat_mode, 1)
        self.assertEqual(msg.user_mode, 2)
        self.assertEqual(msg.intention, 3)
        self.assertEqual(msg.language, 9)
        self.assertEqual(msg.platform, 1)
        self.assertTrue(msg.const_true)
        self.assertFalse(msg.const_false)
        self.assertEqual(msg.user_status, 4)
        self.assertFalse(msg.using_non_persistent_tcp)
        self.assertEqual(msg.trailing_raw, b"")


class TestSimpleRequests(unittest.TestCase):
    def test_keepalive(self):
        msg = make(session.CNwKeepAliveMessage, helpers.keepalive_body())
        self.assertEqual((msg.f_70, msg.f_74, msg.f_78), (11, 22, 33))

    def test_get_user(self):
        msg = make(queries.CNwGetUserMessage, helpers.get_user_body())
        self.assertEqual(msg.target_user_id, 98765)
        self.assertTrue(msg.f_70)

    def test_friend_list(self):
        msg = make(friends.CNwFriendListMessage, helpers.friend_list_body())
        self.assertEqual(msg.friend_ids, [5, 6, 7])

    def test_logout_has_no_extra_fields(self):
        msg = make(session.CNwLogoutMessage, helpers.update_base())
        self.assertEqual(msg.trailing_raw, b"")

    def test_is_alive_marker(self):
        h = MessageHeader(opcode=opcodes.IS_ALIVE, type_ver=0x43,
                          msg_id=1, seq=0, total_seq=0)
        msg = decode_message(h, b"")
        self.assertIsInstance(msg, CNwIsAliveMessage)

    def test_unknown_opcode_keeps_raw(self):
        h = MessageHeader(opcode=14, type_ver=0x43, msg_id=1, seq=0, total_seq=0)
        msg = decode_message(h, b"\xde\xad")
        self.assertIsInstance(msg, CNwUnknownMessage)
        self.assertEqual(msg.trailing_raw, b"\xde\xad")


class TestAckNack(unittest.TestCase):
    def test_ack_via_type_byte(self):
        # response_to_id u32, then u8 + u64 (client Encode order)
        body = helpers.u32(55) + helpers.u8(1) + helpers.u64(123456)
        h = MessageHeader(opcode=1, type_ver=2, msg_id=9, seq=0, total_seq=0)
        msg = decode_message(h, body)
        self.assertIsInstance(msg, CNwAckMessage)
        self.assertEqual(msg.response_to_id, 55)
        self.assertEqual(msg.ack_status, 1)
        self.assertEqual(msg.target_user_id, 123456)

    def test_nack_via_type_byte(self):
        body = helpers.u32(55) + helpers.u8(0) + helpers.ansi(
            "denied", short_length=True
        ) + helpers.u64(123456)
        h = MessageHeader(opcode=2, type_ver=3, msg_id=9, seq=0, total_seq=0)
        msg = decode_message(h, body)
        self.assertIsInstance(msg, CNwNackMessage)
        self.assertEqual(msg.reason, "denied")
        self.assertEqual(msg.target_user_id, 123456)


class TestInstant(unittest.TestCase):
    def test_plain_instant_full_tail(self):
        msg = make(instant.CNwInstantMessage, helpers.instant_body(),
                   opcode=opcodes.INSTANT_MESSAGE)
        self.assertEqual(msg.kind, 1)
        self.assertEqual(msg.origin_port, 5190)
        self.assertEqual(msg.target_user_id, 777)
        self.assertEqual(msg.text, "hello world")
        self.assertEqual(msg.partner_details.user_id, 555)
        self.assertEqual(msg.partner_details.nickname, "Yesh")
        self.assertEqual(msg.partner_details.gender, 1)
        self.assertEqual(msg.font.face, "Arial")
        self.assertTrue(msg.font.bold)
        self.assertEqual(msg.send_to_user_id, 777)
        self.assertEqual(msg.more_brand_id, 1)
        self.assertEqual(msg.trailing_raw, b"")

    def test_instant_without_tail(self):
        msg = make(instant.CNwInstantMessage,
                   helpers.instant_body(with_tail=False),
                   opcode=opcodes.INSTANT_MESSAGE)
        self.assertEqual(msg.text, "hello world")
        self.assertEqual(msg.partner_details.user_id, 555)

    def test_kind_dispatch(self):
        # same body, kind byte 2 -> Url message class
        body = bytearray(helpers.instant_body(with_tail=False))
        body[0] = 2
        h = MessageHeader(opcode=opcodes.INSTANT_MESSAGE, type_ver=0x43,
                          msg_id=1, seq=0, total_seq=0)
        msg = decode_message(h, bytes(body))
        self.assertIsInstance(msg, instant.CNwUrlMessage)


class TestRegistration(unittest.TestCase):
    def test_demographics_and_rsa_tail(self):
        rsa_blob = b"\xaa" * 64  # RSA block, kept raw by design
        body = helpers.registration_body() + rsa_blob
        msg = make(session.CNwRegistrationMessage, body)
        d = msg.demographics
        self.assertEqual(d.first_name, "Yeshurun")
        self.assertEqual(d.last_name, "Brama")
        self.assertEqual(d.age, 19)
        self.assertEqual(d.gender, 1)
        self.assertEqual(d.languages, [1, 2])
        self.assertEqual(d.free_text, "free text here")
        self.assertTrue(d.new_user)
        # the RSA tail is never parsed into demographics fields
        self.assertEqual(msg.rsa_tail, rsa_blob)


if __name__ == "__main__":
    unittest.main()
