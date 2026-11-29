"""Server -> client messages: the layouts the client's Decode reads, and an encoder.

A response to request opcode N has opcode N + 128 and starts with
`response_to_id`, the msg_id of the request [V CNwResponseMessage::Decode
0x1002d2f0]. Layouts use the same field language as `schema.py`, but only the
fixed-size and length-prefixed primitives are needed here. A field left out
of `reply()` is sent as zero / empty.
"""

import struct

from .header import TYPE_ACK

from .reader import DEFAULT_CHARSET

STATUS_OK = 1  # success code of the login and registration responses [V]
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
    # [V Decode 0x1000f540, Encode 0x1000f3e0, getters GetRegID/GetUserID]
    7: ("RegistrationResponse", "registration_id:u64 user_id:u64 status:u8"),
    # [V Decode 0x100036b0] the offline-message sequence range waiting for the user [I]
    27: ("KeepAliveResponse", "first_offline:u32 last_offline:u32"),
    # Friend presence. A notification is one user's state; `length` is the record
    # size without itself (22) so the client can skip unknown extensions.
    # [V CNwFriendNotifications Encode 0x10014a60 / Decode 0x10014b80]
    # [V Decode 0x100080a0] one stored offline message; `message` is the blob the sender gave us
    32: ("GetOfflineResponse", "offline_sequence:u32 sending_time:u32 message:blob16"),
    # [V CChatPartnerDetails::Decode 0x10019070] one user's profile. An empty body
    # (reply with `_empty`) means "no such user" [V 0x1000f1c0]. The record has
    # optional version tails after behind_firewall; we leave them out.
    25: ("GetUserResponse",
         "user_id:u64 ip:u32 port:u16 nickname:str8 url:str8 pict_ind:u16 age:u8 age_range:u8 "
         "gender:u8 languages:blob8 occupation:u8 zodiac:u8 family_status:u8 origin:u64 "
         "occupation2:u8 zodiac2:u8 user_level:u8 match_score:u8 found_in_page:boolean "
         "sort_type:boolean has_free_text:boolean note:utf user_away:boolean interests:[u64]8 "
         "show_id:boolean online:boolean odigo_version:u16 flag:boolean behind_firewall:boolean"),
    # [V Decode 0x1000eb50] how to reach a user; the last fields are read only while bytes remain
    31: ("GetUserNetDetailsResponse",
         "ip:u32 port:u16 online:boolean behind_firewall:boolean using_tcp:boolean flag:boolean "
         "user_status:u8 tcp_p2p_port:u16 odigo_version:u16 published_devices:u8"),
    22: ("CheckBuddiesResponse", "reserved:u16 sequence:u8 notifications:[{Notification}]"),
    29: ("FriendsNotification", "server_time:u32 users:[{FriendState}]8"),  # [V 0x1000afc0]
    45: ("CrudFriendResponse", "reserved:u16 notification:{Notification}"),  # [V 0x1000a4b0]
}
PUSH_FRIENDS = 177  # unsolicited CheckBuddiesResponse layout [V same Encode 0x100090e0]
STRUCTS = {
    "Notification": "length:u8 user_id:u64 connection_status:u8 ip:u32 udp_port:u16 "
                    "tcp_port:u16 client_version:u16 connection_details:u8 user_status:u8 "
                    "published_devices:u8",
    "FriendState": "user_id:u64 status:u8 ip:u32 port:u16 flag1:boolean flag2:boolean",
}

_FIXED = {"u8": ">B", "u16": ">H", "u32": ">I", "u64": ">Q", "boolean": ">?"}


def encode_fields(spec: str, values: dict, charset: str = DEFAULT_CHARSET) -> bytes:
    return b"".join(_encode(token.partition(":")[2], values.get(token.partition(":")[0]), charset)
                    for token in spec.split())


def _encode(type_: str, value, charset: str) -> bytes:
    if type_ in _FIXED:
        return struct.pack(_FIXED[type_], value or 0)
    if type_.startswith("["):  # [T] = u16 count, [T]8 = u8 count, then the items
        item, _, count = type_[1:].partition("]")
        items = value or []
        return (struct.pack(">B" if count else ">H", len(items))
                + b"".join(_encode(item, v, charset) for v in items))
    if type_.startswith("{"):  # a struct from STRUCTS, given as a dict
        return encode_fields(STRUCTS[type_[1:-1]], value or {}, charset)
    data = value or b""  # str16 / blob16 / blob8: a length, then the bytes
    data = data.encode(charset) if isinstance(data, str) else data
    return struct.pack(">H" if type_.endswith("16") or type_ == "utf" else ">B", len(data)) + data


def notification(user_id: int, online: bool = False) -> dict:
    """One user's presence record. Which connection_status value means online is [I]."""
    return dict(length=22, user_id=user_id, connection_status=int(online))


def _message(opcode: int, msg_id: int, response_to: int, spec: str, fields: dict) -> bytes:
    head = struct.pack(">HBIHH", opcode, 0x43, msg_id, 1, 1)
    return head + struct.pack(">I", response_to) + encode_fields(spec, fields)


def reply(request, msg_id: int = 1, **fields) -> bytes:
    """The message buffer answering `request` (a decoded Message)."""
    opcode = request.header.opcode
    spec = "" if fields.get("_empty") else RESPONSES[opcode][1]
    return _message(opcode + RESPONSE_OFFSET, msg_id, request.header.msg_id, spec, fields)


def ack(request, msg_id: int) -> bytes:
    """Server ACK: header type 2, response_to_id, one u32 [V Decode 0x1002ab00]."""
    head = struct.pack(">HBIHH", request.header.opcode, TYPE_ACK, msg_id, 1, 1)
    return head + struct.pack(">II", request.header.msg_id, 0)


def relay(request, msg_id: int) -> bytes:
    """Forward a request to another client unchanged, under a new msg_id."""
    head = struct.pack(">HBIHH", request.header.opcode, 0x43, msg_id, 1, 1)
    return head + request.body


def push_friends(msg_id: int, notifications: list) -> bytes:
    """Unsolicited presence update (opcode 177)."""
    return _message(PUSH_FRIENDS, msg_id, 0, RESPONSES[22][1], dict(notifications=notifications))


def persistent_frame(buffer: bytes) -> bytes:
    """Wrap for the persistent-TCP transport. The client's reader takes
    `0x4F | u16 extra | u16 length | extra bytes | message` and throws the
    extra bytes away [V PersistentListener 0x10004a80], so we send none."""
    return b"\x4f" + struct.pack(">HH", 0, len(buffer)) + buffer


def http_reply(buffer: bytes) -> bytes:
    """Wrap for the HTTP tunnel: the client wants "200 OK", a Content-length,
    and the body after a blank line [V GetHttpReply 0x10005280]."""
    return b"HTTP/1.0 200 OK\r\nContent-length: %d\r\n\r\n" % len(buffer) + buffer
