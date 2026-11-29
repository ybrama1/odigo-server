"""Server -> client messages: the layouts the client's Decode reads, and an encoder.

A response to request opcode N has opcode N + 128 and starts with
`response_to_id`, the msg_id of the request [V CNwResponseMessage::Decode
0x1002d2f0]. Layouts use the same field language as `schema.py`, but only the
fixed-size and length-prefixed primitives are needed here. A field left out
of `reply()` is sent as zero / empty.
"""

import struct

from .header import SIZE
from .reader import DEFAULT_CHARSET

STATUS_OK = 1
RESPONSE_OFFSET = 128

# request opcode -> (name, fields after response_to_id)
RESPONSES: dict[int, tuple[str, str]] = {
    # [V OdigoMsg 0x10012870] Zero IPs are skipped by the client, so a minimal
    # login reply needs only status and server_time.
    5: ("LoginResponse",
        "status:u8 server_time:u64 rt_ip:u32 rt_alt_ip:u32 stat_ip:u32 stat_alt_ip:u32 "
        "med_ip:u32 med_alt_ip:u32 update_required:boolean update_forced:boolean "
        "latest_version:u16 download_url:str16 im_mask:u8 is_representative:boolean "
        "rep_description:blob8 registration_id:u64 irc_ip:u32 irc_port:u16"),
    # [V OdigoMsg 0x1000f540] which id is which is [I]; the wire is two u64 and a u8.
    7: ("RegistrationResponse", "user_id:u64 registration_id:u64 status:u8"),
}

_FIXED = {"u8": ">B", "u16": ">H", "u32": ">I", "u64": ">Q", "boolean": ">?"}


def encode_fields(spec: str, values: dict, charset: str = DEFAULT_CHARSET) -> bytes:
    out = b""
    for token in spec.split():
        name, _, type_ = token.partition(":")
        value = values.get(name)
        if type_ in _FIXED:
            out += struct.pack(_FIXED[type_], value or 0)
        else:  # str16 / blob8: a length, then the bytes
            data = (value or b"")
            data = data.encode(charset) if isinstance(data, str) else data
            out += struct.pack(">H" if type_ == "str16" else ">B", len(data)) + data
    return out


def reply(request, msg_id: int = 1, **fields) -> bytes:
    """The message buffer answering `request` (a decoded Message)."""
    name, spec = RESPONSES[request.header.opcode]
    opcode = request.header.opcode + RESPONSE_OFFSET
    head = struct.pack(">HBIHH", opcode, 0x43, msg_id, 1, 1)
    body = struct.pack(">I", request.header.msg_id) + encode_fields(spec, fields)
    assert len(head) == SIZE
    return head + body


def persistent_frame(buffer: bytes) -> bytes:
    """Wrap for the persistent-TCP transport. The client's reader takes
    `0x4F | u16 extra | u16 length | extra bytes | message` and throws the
    extra bytes away [V PersistentListener 0x10004a80], so we send none."""
    return b"\x4f" + struct.pack(">HH", 0, len(buffer)) + buffer


def http_reply(buffer: bytes) -> bytes:
    """Wrap for the HTTP tunnel: the client wants "200 OK", a Content-length,
    and the body after a blank line [V GetHttpReply 0x10005280]."""
    return b"HTTP/1.0 200 OK\r\nContent-length: %d\r\n\r\n" % len(buffer) + buffer


def minimal_reply(request, msg_id: int = 1) -> bytes | None:
    """The smallest success answer, or None if we have no layout for it."""
    if request.header.opcode not in RESPONSES:
        return None
    return reply(request, msg_id, status=STATUS_OK, **(
        {"user_id": 1, "registration_id": 1} if request.name == "Registration" else {}))
