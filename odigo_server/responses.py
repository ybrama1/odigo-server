"""Server -> client messages: the layouts the client's Decode reads, and builders.

A response to request opcode N has opcode N + 128 and starts with
`response_to_id`, the msg_id of the request [V CNwResponseMessage::Decode
0x1002d2f0]. Layouts use the field language of `schema.py`; a field left out
of `reply()` is sent as zero / empty.
"""

import struct

from .header import TYPE_ACK, Header
from .schema import STRUCTS, encode_fields

RESPONSE_OFFSET = 128
INSTANT_OPCODE = 41
PUSH_FRIENDS = 177  # unsolicited CheckBuddiesResponse layout [V same Encode 0x100090e0]

# request opcode -> (name, fields after response_to_id)
RESPONSES: dict[int, tuple[str, str]] = {
    # [V OdigoMsg 0x10012870] Zero IPs are skipped by the client, so a minimal
    # login reply needs only status and server_time.
    5: ("LoginResponse",
        "status:u8 server_time:u64 rt_ip:u32 rt_alt_ip:u32 stat_ip:u32 stat_alt_ip:u32 "
        "med_ip:u32 med_alt_ip:u32 update_required:boolean update_forced:boolean "
        "latest_version:u16 download_url:str16 im_mask:u8 is_representative:boolean "
        "rep_description:blob8 registration_id:u64 irc_ip:u32 irc_port:u16"),
    # [V Decode 0x100119a0] the key is the server's RSA public key; the client
    # accepts any length > 0 here but needs a valid key to send Registration
    36: ("AuthResponse", "challenge_type:u8 key:blob16"),
    # [V Decode 0x1000f540, Encode 0x1000f3e0, getters GetRegID/GetUserID]
    7: ("RegistrationResponse", "registration_id:u64 user_id:u64 status:u8"),
    # [V Decode 0x100036b0] the offline-message sequence range waiting for the user [I]
    27: ("KeepAliveResponse", "first_offline:u32 last_offline:u32"),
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
    # [V Decode 0x10004d40] counts of hidden users, an encryption byte (0 = none, the
    # only value we send), a u16, then a u8 count and that many Partner records
    11: ("ChatPartnersQueryResponse",
         "invisible_in_page:u16 invisible_in_site:u16 encryption:u8 reserved:u16 "
         "users:[{Partner}/incl16]8"),
    # [V plain CNwAckMessage decoder 0x1002ab00 handles opcode 165]
    37: ("ReconnectResponse", "extra:u32"),
    # [V Decode 0x10002db0] ad parameters; all zero / empty means "no ads" [I]
    34: ("GetBrandAdsParamsResponse",
         "url:str16 flag:boolean text:str16 number:u32 b1:u8 b2:u8 b3:u8 s1:u16 s2:u16 b4:u8 "
         "flag2:boolean flag3:boolean text2:str16 text3:str16 text4:str16"),
    # [V Decode 0x10014410] u16, u16, then plugin records (we send none)
    65: ("PluginsVerificationResponse", "reserved:u16 count:u16"),
    # [V Decode 0x1000c120] u16, u16, then user records (we send none)
    48: ("GetNewFriendsDetailsResponse", "reserved:u16 count:u16"),
    # [V Decode 0x10010f30, CSearchDetails::Decode 0x10021bd0] more-records flag, encryption
    # byte (0 = records readable), u16 count, records
    35: ("SpecialSearchResponse", "has_more:boolean encryption:u8 users:[{SearchResult}]"),
    # [V Decode 0x10006570, shared by the statistics (10) and realtime (18) graph queries]
    # encryption byte (must be 0), u16, u8 population segment, u8 item count, items.
    # The client repeats the realtime query every 20 s until it gets this answer.
    10: ("GraphQueryResponse", "encryption:u8 reserved:u16 population_segment:u8 count:u8"),
    18: ("GraphQueryResponse", "encryption:u8 reserved:u16 population_segment:u8 count:u8"),
    # Friend presence (Notification struct below)
    22: ("CheckBuddiesResponse", "reserved:u16 sequence:u8 notifications:[{Notification}]"),
    29: ("FriendsNotification", "server_time:u32 users:[{FriendState}]8"),  # [V 0x1000afc0]
    45: ("CrudFriendResponse", "reserved:u16 notification:{Notification}"),  # [V 0x1000a4b0]
}

# Friend presence. A notification is one user's state; `length` is the record
# size without itself (22) so the client can skip unknown extensions.
# [V CNwFriendNotifications Encode 0x10014a60 / Decode 0x10014b80]
STRUCTS.update({
    "Notification": "length:u8 user_id:u64 connection_status:u8 ip:u32 udp_port:u16 "
                    "tcp_port:u16 client_version:u16 connection_details:u8 user_status:u8 "
                    "published_devices:u8",
    # One chat partner [V CChatPartnerDetails::DecodeCPDM 0x10019890; field meanings from the
    # getters at those offsets]. The record is led by its own size (see schema `incl16`).
    "Partner": "user_id:u64 pict_ind:u16 ip:u32 port:u16 brand_id:u16 odigo_version:u16 "
               "match_score:u8 mood:u8 intentions:u8 note:utf nickname:str8 gender:u8 "
               "web_flags:u8 user_status:u8 tcp_p2p_port:u16 devices:u8",
    "SearchResult": "reserved:u16 user_id:u64 hide_id:boolean nickname:str16 first_name:str16 "
                    "last_name:str16 email:str16 age_range:u8 gender:u8 geo:u64",
    "FriendState": "user_id:u64 status:u8 ip:u32 port:u16 flag1:boolean flag2:boolean",
})


def notification(user_id: int, online: bool = False) -> dict:
    """One user's presence record. Which connection_status value means online is [I]."""
    return dict(length=22, user_id=user_id, connection_status=int(online))


def _build(header: Header, response_to: int, spec: str, fields: dict) -> bytes:
    return header.pack() + struct.pack(">I", response_to) + encode_fields(spec, fields)


def reply(request, msg_id: int, **fields) -> bytes:
    """The message answering `request` (a decoded Message). `_empty=True` sends
    just the response_to_id, which some responses use for "nothing found"."""
    opcode = request.header.opcode
    spec = "" if fields.get("_empty") else RESPONSES[opcode][1]
    return _build(Header.new(opcode + RESPONSE_OFFSET, msg_id), request.header.msg_id, spec, fields)


def ack(request, msg_id: int, as_response: bool = False) -> bytes:
    """Server ACK: header type 2, response_to_id, one u32 [V Decode 0x1002ab00].

    The client keeps a posted message in its outbox and resends it every ~10 s until a
    message arrives with the request's *response opcode* (request + 128) and its id as
    response_to_id [V COutbox::AddMessage 0x10004110 subscribes to GetResponseOpcode,
    OnNwMessageArrived 0x100042e0 removes by GetResponseToId; opcode = base + request
    opcode, CNwMessage ctor 0x1002b330]. `as_response` uses that opcode. The log shows
    SendOffline resent after exactly 10 s when we ACKed with the request opcode."""
    opcode = request.header.opcode + (RESPONSE_OFFSET if as_response else 0)
    return _build(Header.new(opcode, msg_id, TYPE_ACK), request.header.msg_id,
                  "extra:u32", {})


def relay(request, msg_id: int) -> bytes:
    """Forward a request to another client unchanged, under a new msg_id."""
    return Header.new(request.header.opcode, msg_id).pack() + request.body


# An instant text message as the client reads it [V CNwBaseInstantMessage layout, see messages.INSTANT]
TEXT_MESSAGE = (
    "kind:u8 encryption_kind:u16 origin_ip:u32 origin_port:u32 origin_message_id:u32 origin_user_id:u64 target_user_id:u64 "
    "f_s1:u16 from_mediator:boolean text_format:u8 text:utf partner_details:{PartnerDetails}/16 "
    "font:{Font}/16 message_from_code:u8 message_from_text:blob16 send_to_user_id:u64 f_s2:u16 "
    "more_brand_id:u16 private:blob16")


# What a real client puts in its own instant messages [V real log, 22:42:06]; the client
# renders our messages with these, so an empty font (size 0, no face) is avoided [I].
CLIENT_VERSION = 0x0415
REAL_FONT = dict(face="Arial", size=12, color=0x00FFFFFF, back_color=0x00161616, f_20=0x04090409)
MESSAGE_FROM_CODE = 0x60


def text_message(msg_id: int, sender: dict, to_user_id: int, text: str) -> bytes:
    """A plain text message from `sender` (a PartnerDetails dict) to `to_user_id`,
    filled like one a real client sent: encryption kind 1, its version, origin
    user and message id, a real font [V real log; that the client needs them is I].
    origin_ip/port stay 0: the client reads them only for mediator messages
    [V OdigoEngineDll 0x10008bf1] and uses the connection's address otherwise."""
    fields = dict(kind=1, encryption_kind=1, origin_message_id=msg_id, origin_user_id=sender["user_id"],
                  target_user_id=to_user_id, f_s1=CLIENT_VERSION, text_format=1, text=text,
                  partner_details=dict(sender, brand_id=CLIENT_VERSION), font=REAL_FONT,
                  message_from_code=MESSAGE_FROM_CODE, send_to_user_id=to_user_id, more_brand_id=1)
    return Header.new(INSTANT_OPCODE, msg_id).pack() + encode_fields(TEXT_MESSAGE, fields)


def push_friends(msg_id: int, notifications: list) -> bytes:
    """Unsolicited presence update."""
    return _build(Header.new(PUSH_FRIENDS, msg_id), 0, RESPONSES[22][1],
                  dict(notifications=notifications))
