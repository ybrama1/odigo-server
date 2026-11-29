"""Independent encoder mirror used ONLY by the tests.

These builders are written straight from the documented wire spec (the
same spec the decoders were built from), so the tests check the decoder
against the spec, not against itself.
"""

from __future__ import annotations

import struct

CHARSET = "cp1255"


def u8(v: int) -> bytes:
    return struct.pack(">B", v)


def u16(v: int) -> bytes:
    return struct.pack(">H", v)


def u32(v: int) -> bytes:
    return struct.pack(">I", v)


def u64(v: int) -> bytes:
    return struct.pack(">Q", v)


def boolean(v: bool) -> bytes:
    return b"\x01" if v else b"\x00"


def ansi(s: str, short_length: bool = False) -> bytes:
    raw = s.encode(CHARSET)
    return (u8(len(raw)) if short_length else u16(len(raw))) + raw


def utf(s: str) -> bytes:
    raw = s.encode("utf-8")
    return u16(len(raw)) + raw


def blob(data: bytes, short_length: bool = False) -> bytes:
    return (u8(len(data)) if short_length else u16(len(data))) + data


def header(
    opcode: int,
    msg_id: int = 1,
    type_ver: int = 0x43,
    seq: int = 0,
    total_seq: int = 0,
    compressed: bool = False,
) -> bytes:
    if compressed:
        opcode |= 0x80
    return struct.pack(">HBIHH", opcode, type_ver, msg_id, seq, total_seq)


def http_post(body: bytes, host: str = "localhost", port: int = 5190) -> bytes:
    """Wrap a message buffer the way the client's HTTP tunnel does.
    [V OdigoNet CTcpNetConnection::SendRequest]"""
    head = (
        f"POST http://{host}:{port} HTTP/1.0\r\n"
        "Accept: application/octet-stream\n"
        "User-Agent: Mozilla/4.0 (compatible; MSIE 5.0; Windows NT)\n"
        "Proxy-Connection: Keep-Alive\n"
        "Content-type: application/octet-stream\n"
        f"Content-length: {len(body)}\n"
        "\n"
    )
    return head.encode("latin-1") + body


# ----------------------------------------------------------------------
# Composite fixtures (mirror the C++ Encode chains)
# ----------------------------------------------------------------------
def request_base(user_id: int = 123456, brand_id: int = 7) -> bytes:
    return u64(user_id) + u16(brand_id)


def update_base(update_id: int = 42, **kw) -> bytes:
    return request_base(**kw) + u64(update_id)


def auth_base(password: bytes = b"s3cret", **kw) -> bytes:
    return (
        update_base(**kw)
        + u64(0xAAAA)          # auth_field_80
        + u64(0xBBBB)          # auth_field_78
        + u8(len(password))
        + password
    )


def login_body() -> bytes:
    return (
        auth_base()
        + u16(0x414)           # odigo_version
        + u32(1000)            # update_num
        + u8(1)                # chat_mode
        + u8(2)                # user_mode
        + u8(3)                # intention
        + u16(9)               # language
        + u16(0)               # f_60
        + u8(1)                # platform
        + boolean(True)        # const true
        + boolean(False)       # const false
        + u8(0)                # behind_firewall
        + u16(4)               # user_status
        + boolean(False)       # using_non_persistent_tcp
    )


def keepalive_body() -> bytes:
    return update_base() + u32(11) + u32(22) + u32(33)


def get_user_body(target: int = 98765) -> bytes:
    return request_base() + u64(target) + boolean(True)


def friend_list_body(ids=(5, 6, 7)) -> bytes:
    return update_base() + u16(len(ids)) + b"".join(u64(i) for i in ids)


def partner_details(user_id: int = 555, nick: str = "Yesh") -> bytes:
    return (
        u64(user_id)
        + u16(1)               # brand_id
        + ansi(nick, short_length=True)
        + u64(0)               # f_38
        + u8(0) + u8(0)
        + u8(1)                # gender
        + u8(0) + u8(0) + u8(0) + u8(0)
        + boolean(False) * 3
        + boolean(True)        # show_id
        + boolean(False)       # behind_firewall
        + u16(0)               # f_short
        + ansi("", short_length=True)   # f_20
        + u8(0)                # picture: u8 length 0
        + u8(0)                # 0 interests
        # no version tail
    )


def instant_body(
    text: str = "hello world",
    target: int = 777,
    with_tail: bool = True,
    text_format: int = 1,
) -> bytes:
    body = (
        u8(1)                  # kind = Instant
        + u16(0)               # message_type
        + u32(0) + u32(5190) + u32(0)   # f_64, origin_port, f_6c
        + u64(0)               # f_74
        + u64(target)          # target_user_id
        + u16(0)               # f_s1
        + boolean(False)       # from_mediator
        + u8(text_format)      # text_format
        + (utf(text) if text_format else ansi(text))
    )
    pd = partner_details()
    body += u16(len(pd)) + pd
    if with_tail:
        font = (
            ansi("Arial", short_length=True)
            + u8(10) + boolean(False) + boolean(True)
            + u32(0x000000FF) + u32(0x00FFFFFF)
            + u16(0) + u32(0)
        )
        body += (
            u16(len(font)) + font
            + u8(0)                    # message_from_code
            + u16(0)                   # message_from_text: len 0
            + u64(target)              # send_to_user_id
            + u16(0)                   # f_s2
            + u16(1)                   # more_brand_id
            + u16(0)                   # private data length 0
        )
    return body


def registration_body() -> bytes:
    demographics = (
        ansi("Yeshurun", short_length=True)
        + ansi("Brama", short_length=True)
        + u8(19)                       # age
        + u8(0)                        # 0 interests
        + u8(0) + u8(0)
        + u8(1)                        # gender
        + u64(0)                       # birthday
        + u8(1) + u8(2) + u8(3)        # occupation/zodiac/family
        + u16(0)                       # f_short
        + u8(2) + u8(1) + u8(2)        # 2 languages: 1, 2
        + utf("free text here")
        + boolean(False)               # f_4c
        + boolean(True)                # new_user
        + boolean(True)                # show_id
        + u16(0)                       # f_64 empty string
        + boolean(False)               # f_60
        + u16(0)                       # f_short2
        # no version tail
    )
    return auth_base() + demographics


def persistent_frame(body: bytes, a: int = 1, ftype: int = 0x4F) -> bytes:
    """One persistent-TCP frame as the client's SendData builds it:
    type 'O', u16 BE 1, u16 BE length, body. [V OdigoNet 0x100046c0]"""
    return bytes([ftype]) + a.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body
