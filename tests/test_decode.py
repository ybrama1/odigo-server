import unittest

from odigo_server import DecodeError, Header, decode_message
from odigo_server.reader import Reader
from tests.wire import *


def decode(opcode, body, **kw):
    return decode_message(Header.parse(header(opcode, **kw)), body)


class TestReader(unittest.TestCase):
    def test_integers_are_big_endian(self):
        r = Reader(u8(1) + u16(2) + u32(3) + u64(2**40))
        self.assertEqual((r.u8(), r.u16(), r.u32(), r.u64()), (1, 2, 3, 2**40))

    def test_boolean_is_true_only_for_one(self):
        r = Reader(b"\x01\x02\x00")
        self.assertEqual([r.boolean(), r.boolean(), r.boolean()], [True, False, False])

    def test_strings(self):
        r = Reader(str8("שלום") + str16("abc") + utf("é"))
        self.assertEqual((r.str8(), r.str16(), r.utf()), ("שלום", "abc", "é"))

    def test_colorref_rotation(self):
        self.assertEqual(Reader(u32(0x00112233)).colorref(), 0x11 | (0x2233 << 8))

    def test_short_buffer_raises(self):
        with self.assertRaises(DecodeError):
            Reader(b"\x00").u16()


class TestHeader(unittest.TestCase):
    def test_fields_and_compression_flag(self):
        h = Header.parse(header(27, msg_id=9, seq=1, total=2, compressed=True))
        self.assertEqual((h.opcode, h.type, h.msg_id, h.seq, h.total_seq, h.compressed),
                         (27, 0x43, 9, 1, 2, True))

    def test_rejects_short_and_out_of_range(self):
        with self.assertRaises(DecodeError):
            Header.parse(b"\x00" * 10)
        with self.assertRaises(DecodeError):
            Header.parse(header(27, total=0x15))


class TestRequests(unittest.TestCase):
    def test_login(self):
        body = (AUTH + u16(0x414) + u32(1000) + u8(1) + u8(2) + u8(3) + u16(9) + u16(0)
                + u8(1) + flag(True) + flag(False) + u8(0) + u16(4) + flag(False))
        m = decode(5, body)
        self.assertEqual(m.name, "Login")
        self.assertEqual((m.user_id, m.brand_id, m.update_id), (123456, 7, 42))
        self.assertEqual((m.auth_80, m.auth_78, m.password), (0xAAAA, 0xBBBB, b"s3cret"))
        self.assertEqual((m.odigo_version, m.update_num, m.language), (0x414, 1000, 9))
        self.assertEqual(m.unparsed, b"")

    def test_keepalive_and_list(self):
        self.assertEqual(decode(27, UPDATE + u32(11) + u32(22) + u32(33)).f_74, 22)
        ids = decode(29, UPDATE + u16(3) + b"".join(map(u64, (5, 6, 7)))).friend_ids
        self.assertEqual(ids, [5, 6, 7])

    def test_no_field_messages(self):
        self.assertEqual(decode(6, UPDATE).name, "Logout")
        self.assertEqual(decode(24, b"").name, "IsAlive")

    def test_unknown_opcode_keeps_body(self):
        m = decode(14, b"\xde\xad")
        self.assertEqual((m.name, m.unparsed), ("Unknown(14)", b"\xde\xad"))

    def test_extra_bytes_are_kept(self):
        self.assertEqual(decode(6, UPDATE + b"xy").unparsed, b"xy")

    def test_truncated_body_raises(self):
        with self.assertRaises(DecodeError):
            decode(27, UPDATE + u32(1))

    def test_synchronize_friend_list_groups(self):
        entry = u8(1) + u32(77) + u8(2) + u8(0)
        body = UPDATE + u16(1) + u8(0) + u16(2) + entry * 2 + u16(1) + entry
        groups = decode(46, body).groups
        self.assertEqual([len(g) for g in groups], [2, 1])
        self.assertEqual(groups[0][0]["friend_id"], 77)


class TestAckNack(unittest.TestCase):
    def test_ack_is_chosen_by_type_byte(self):
        m = decode(1, u32(55) + u8(1) + u64(123456), type_=2)
        self.assertEqual((m.name, m.response_to_id, m.target_user_id), ("Ack", 55, 123456))

    def test_nack(self):
        m = decode(2, u32(55) + u8(0) + str8("denied") + u64(9), type_=3)
        self.assertEqual((m.name, m.reason), ("Nack", "denied"))


DEMOGRAPHICS = (str8("Yeshurun") + str8("Brama") + u8(19) + u8(0) + u8(0) + u8(0) + u8(1)
                + u64(0) + u8(1) + u8(2) + u8(3) + u16(0) + u8(2) + u8(1) + u8(2)
                + utf("free text") + flag(False) + flag(True) + flag(True) + u16(0)
                + flag(False) + u16(0))


class TestDemographics(unittest.TestCase):
    def test_registration_keeps_rsa_tail_raw(self):
        m = decode(7, AUTH + DEMOGRAPHICS + b"\xaa" * 64)
        d = m.demographics
        self.assertEqual((d["first_name"], d["age"], d["languages"], d["free_text"]),
                         ("Yeshurun", 19, [1, 2], "free text"))
        self.assertEqual(m.rsa_tail, b"\xaa" * 64)

    def test_update_without_and_with_version_tail(self):
        short = decode(15, AUTH + DEMOGRAPHICS).demographics
        self.assertNotIn("has_voice_chat", short)
        tail = flag(True) + str8("a") + str8("b") + str16("c") + flag(False) + str8("") \
            + flag(True) + flag(False)
        full = decode(15, AUTH + DEMOGRAPHICS + tail).demographics
        self.assertEqual((full["has_voice_chat"], full["str_84"]), (True, "c"))


PARTNER = (u64(555) + u16(1) + str8("Yesh") + u64(0) + u8(0) + u8(0) + u8(1) + u8(0) * 4
           + flag(False) * 3 + flag(True) + flag(False) + u16(0) + str8("") + blob8(b"")
           + u8(0))
FONT = str8("Arial") + u8(10) + flag(False) + flag(True) + u32(255) + u32(0xFFFFFF) + u16(0) + u32(0)


def instant(kind=1, text_format=1, text="hello", tail=True, private=b"", target=777, origin=555):
    body = (u8(kind) + u16(0) + u32(0) + u32(5190) + u32(0) + u64(origin) + u64(target) + u16(0)
            + flag(False) + u8(text_format) + (utf(text) if text_format else str16(text))
            + blob16(PARTNER))
    if tail:
        body += (blob16(FONT) + u8(0) + blob16(b"") + u64(target) + u16(0)
                 + u16(1) + blob16(private))
    return body


# Captured from the real client: it sent "hello" to the bot as an add-friend request (kind 4).
# Its partner block is 5 bytes shorter than its length prefix, which used to fail the decode.
REAL_ADD_FRIEND = bytes.fromhex(
    "04 00 01 ac 1e c0 01 00 00 6f b4 00 00 36 73 00 00 00 00 6b 0c 8b 67 00 00 00 00 00 01 86 "
    "9f 04 15 00 01 00 05 68 65 6c 6c 6f 00 2f 00 00 00 00 6b 0c 8b 67 04 15 09 75 73 65 72 54 "
    "65 73 74 31 00 00 00 18 36 f1 a0 60 00 02 01 00 00 00 01 01 00 00 00 01 01 00 00 17 05 41 "
    "72 69 61 6c 0c 00 00 00 ff ff ff 00 16 16 16 00 00 04 09 04 09 60 00 00 00 00 00 00 00 01 "
    "86 9f 00 02 00 00 00 08 00 00 00 00 00 00 00 00".replace(" ", ""))


class TestCompressionBit(unittest.TestCase):
    def test_real_opcode_169_is_not_compressed(self):
        """The client's InstantResponse (22:42:06 log) starts 00 a9: opcode 169, no zlib.
        Reading 0x80 as the flag made it 'opcode 41, compressed' and zlib failed."""
        h = Header.parse(bytes.fromhex("00a9430000 3ea9 0001 0001".replace(" ", "")))
        self.assertEqual((h.opcode, h.compressed), (169, False))
        self.assertEqual(Header.parse(bytes.fromhex("80 1b 43 00 00 00 09 00 01 00 01".replace(" ", ""))).compressed, True)


class TestInstant(unittest.TestCase):
    def test_real_add_friend_request_keeps_its_head(self):
        m = decode(41, REAL_ADD_FRIEND, msg_id=0x3673)
        self.assertEqual((m.name, m.text, m.target_user_id, m.origin_user_id, m.origin_port),
                         ("InstantMessage:AddFriendRequest", "hello", 99999, 1795984231, 28596))
        self.assertIn("undecoded_tail", m.fields)

    def test_plain_message_with_all_blocks(self):
        m = decode(41, instant())
        self.assertEqual((m.name, m.text, m.target_user_id), ("InstantMessage:Instant", "hello", 777))
        self.assertEqual((m.partner_details["nickname"], m.font["face"], m.more_brand_id),
                         ("Yesh", "Arial", 1))
        self.assertEqual(m.unparsed, b"")

    def test_without_optional_tail_and_with_ansi_text(self):
        m = decode(41, instant(tail=False, text_format=0, text="plain"))
        self.assertEqual(m.text, "plain")
        self.assertNotIn("font", m.fields)

    def test_kind_selects_private_fields(self):
        m = decode(41, instant(kind=2, private=str16("http://x") + flag(True)))
        self.assertEqual((m.name, m.private["url"]), ("InstantMessage:Url", "http://x"))
        m = decode(41, instant(kind=60, private=str16("alert") + flag(True) + u32(1) + u8(2)))
        self.assertEqual((m.name, m.private["str_180"]), ("InstantMessage:ServerMessage", "alert"))

    def test_unknown_kind_keeps_private_raw(self):
        m = decode(41, instant(kind=99, private=b"zz"))
        self.assertEqual((m.name, m.private), ("InstantMessage:Unknown", {"unparsed": b"zz"}))


if __name__ == "__main__":
    unittest.main()


class TestEncodeDecodeRoundTrip(unittest.TestCase):
    def test_every_supported_type_survives_a_round_trip(self):
        from odigo_server.schema import STRUCTS, decode_fields, encode_fields
        STRUCTS["Pair"] = "a:u8 b:str8"
        spec = "n:u32 id:u64 ok:boolean s:str16 u:utf blob:blob8 ids:[u64]8 pairs:[{Pair}] one:{Pair}"
        values = dict(n=7, id=2**40, ok=True, s="shalom", u="\u05e9", blob=b"\x01\x02", ids=[1, 2],
                      pairs=[dict(a=1, b="x"), dict(a=2, b="y")], one=dict(a=3, b="z"))
        out = {}
        decode_fields(spec, Reader(encode_fields(spec, values)), out)
        self.assertEqual(out, values)
