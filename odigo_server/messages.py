"""Every request the Odigo 3.0 client sends, as data.

Field order is the order of the client's *Encode* function, which is what a
server receives (the client's own Decode functions carry version skew).
Evidence for each entry is the address of that Encode in OdigoMsg.dll:
[V] = verified in the disassembly, [I] = inferred. Fields whose meaning
could not be recovered are named after their object offset (f_70, str_7c).
Field language: see schema.py.
"""

from .reader import Reader
from .schema import CUSTOM, STRUCTS, decode_fields

# ---- shared prefixes: the original's class chain, flattened ----------
REQUEST = "user_id:u64 brand_id:u16"                       # CNwRequestMessage 0x1002c740
UPDATE = REQUEST + " update_id:u64"                        # CNwRequestUpdateMessage 0x1002cc40
AUTH = UPDATE + " auth_80:u64 auth_78:u64 password:blob8"  # CNwAuthenticatedRequestMessage 0x1002ad90

# ---- ACK / NACK: chosen by the header type byte, not the opcode ------
ACK = "response_to_id:u32 ack_status:u8 target_user_id:u64"                       # 0x1002a9a0
NACK = "response_to_id:u32 nack_status:u8 reason:str8 target_user_id:u64"         # 0x1002c300

# ---- embedded structs ------------------------------------------------
STRUCTS.update({
    "Browser": "f_00:u8 str_08:str8 str_0c:str8 str_10:str16 f_14:u32 f_1c:boolean "
               "f_18:boolean f_20:u8 f_21:u8 str_24:str8 str_28:str8 str_2c:str16",  # 0x10016270
    "Font": "face:str8 size:u8 italic:boolean bold:boolean color:colorref "
            "back_color:colorref charset:u16 f_20:u32",                              # 0x1001e180
    "CellEntry": "id:u32 flag:u8",
    "Cell": "str_00:str8 str_04:str8 str_08:str8 str_0c:str8 str_10:str8 "
            "f_14:u8 f_15:u8 f_16:u8 entries:[{CellEntry}]",                         # 0x10017a40
    # CChatPartnerDetails::EncodeMsgOrder 0x100183f0; two version-gated tails
    "PartnerDetails": "user_id:u64 brand_id:u16 nickname:str8 f_38:u64 f_b1:u8 f_b2:u8 "
                      "gender:u8 f_b4:u8 f_b5:u8 f_b6:u8 f_b7:u8 f_4c:boolean f_50:boolean "
                      "f_60:boolean show_id:boolean behind_firewall:boolean f_short:u16 "
                      "f_20:str8 picture:blob8 interests:[u64]8 "
                      "? using_tcp:boolean hide_ip:boolean has_voice_chat:boolean str_7c:str8 "
                      "str_80:str8 str_84:str16 f_short2:u16 f_90:boolean f_b8:u8 "
                      "published_devices:[u8]8 f_b9:u8 f_88:boolean "
                      "? str_64:str16 str_58:str16",
    # CDemographicDetails::Decode 0x1001d290, cross-checked with Encode 0x1001ced0
    "DemographicsCore": "first_name:str8 last_name:str8 age:u8 interests:[u64]8 f_b1:u8 f_b2:u8 "
                        "gender:u8 birthday:u64 occupation:u8 zodiac:u8 family_status:u8 "
                        "f_short:u16 languages:[u8]8 free_text:utf f_4c:boolean new_user:boolean "
                        "show_id:boolean f_64:str16 f_60:boolean f_short2:u16",
    "SyncFriend": "action:u8 friend_id:u32 group_id:u8 flag1:u8",                    # 0x10015220
    "Plugin": "data_length:u16 name:str16 version:str16 guid:blob16",                # 0x100155c0
    "AdReport": "f_00:u32 f_04:u32 f_08:u16 f_10:u32 f_14:u16 f_16:u16",             # 0x10015b50
    "StatReport": "f_00:u32 f_04:u32 f_08:u16 f_10:u32 f_14:u32",  # 0x10022a50, same as CChannelReportData 0x10017c40
    "GraphQuery": "f_b1:u8 f_b2:u8 f_b3:u8 f_b4:u8 f_0c:u32 f_10:u64 f_20:u64 f_18:u64 "
                  "f_b5:u8 f_2c:boolean f_30:boolean",    # CParameterizedQuery 0x1001fe80 + CGraphQuery 0x1001e640
    "File": "file_name:str16 file_size:u64",                                         # 0x1001de40
})
STRUCTS["Demographics"] = (  # the full layout, with the client-version tails
    STRUCTS["DemographicsCore"]
    + " ? has_voice_chat:boolean str_7c:str8 str_80:str8 str_84:str16 hide_ip:boolean "
      "str_a4:str8 const_true:boolean using_tcp:boolean"
    + " ? new_password:blob8 f_loop:[u8]8 str_b8:str8"
    + " ? f_b9:u8 cell_details:{Cell}/16"
    + " ? const_one:u16 client_version:u16"
)

# ---- opcode -> (name, fields): client -> server requests -------------
MESSAGES: dict[int, tuple[str, str]] = {
    5:  ("Login", AUTH + " odigo_version:u16 update_num:u32 chat_mode:u8 user_mode:u8 "
         "intention:u8 language:u16 f_60:u16 platform:u8 const_true:boolean "
         "const_false:boolean behind_firewall:u8 tcp_p2p_port:u16 "
         "using_non_persistent_tcp:boolean"),                                         # 0x10011cc0
    6:  ("Logout", UPDATE),
    # The RSA tail (OdigoSec) has no length prefix, so it is kept raw after
    # the fixed demographics prefix. [V 0x1000179d; boundary I]
    7:  ("Registration", AUTH + " demographics:{DemographicsCore} rsa_tail:rest"),
    8:  ("PositionUpdate", UPDATE + " f_70:u8 browser_data:{Browser}"),              # 0x10006ba0
    9:  ("CheckPresence", REQUEST + " sequence:u8 slot:u8 protocol:str8 host:str8 "
         "file:str16 f_78:u64"),                                                      # 0x100051c0
    10: ("StatisticsGraphQuery", REQUEST + " query:{GraphQuery} f_s1:u16 f_s2:u16"),
    11: ("ChatPartnersQuery", REQUEST + " f_88:boolean f_b1:u8 query_text:str8 f_b2:u8 "
         "f_b3:u8 f_b4:u8 f_b5:u8 f_7c:u32 f_80:u64 f_a8:u64 f_b6:u8 f_b7:u8 f_b8:u8 "
         "f_b9:u8 f_ba:u8 f_9c:boolean f_s1:u16 f_s2:u16 f_s3:u16 f_bb:u8 "
         "brand_fields:[u8]"),                                                        # 0x100042b0
    12: ("ChatModeUpdate", REQUEST + " f_b1:u8 mood:u8 f_b3:u8 user_id_6c:u64 "
         "user_status:u8"),                                                           # 0x1000db80
    15: ("DemographicsUpdate", AUTH + " demographics:{Demographics}"),
    16: ("AdsUsageReport", UPDATE + " f_78:u64 machine_id:u64 ad_reports:[{AdReport}] "
         "stat_reports:[{StatReport}] channel_reports:[{StatReport}]"),
    18: ("RealtimeGraphQuery", REQUEST + " query:{GraphQuery} f_s1:u16 f_s2:u16"),
    19: ("CrudNote", UPDATE + " f_b1:u8 note_index:u8 str_74:str8 str_78:str8 "
         "str_7c:str8 text:utf expire_date:u64"),
    20: ("CrudBuddy", REQUEST + " action:u8 f_74:u64 buddy_id:u64"),                  # 0x10009650
    22: ("CheckBuddies", REQUEST + " f_b1:u8 buddy_id:u64"),                          # 0x10008cf0
    23: ("UserAway", UPDATE + " away:boolean"),                                       # 0x1000fcb0
    24: ("IsAlive", ""),  # no class in the client; the engine just skips it [V 0x100120cf]
    25: ("GetUser", REQUEST + " target_user_id:u64 f_70:boolean"),
    27: ("KeepAlive", UPDATE + " f_70:u32 f_74:u32 f_78:u32"),
    29: ("FriendList", UPDATE + " friend_ids:[u64]"),                                 # 0x1000a8d0
    30: ("UserDetailsSync", AUTH),                                                    # 0x10010010
    31: ("GetUserNetDetails", REQUEST),  # inherits the base Encode; no fields of its own
    32: ("GetOffline", UPDATE + " f_70:u32"),
    33: ("SendOffline", UPDATE + " target_user_id:u64 timestamp:u32 message_blob:blob16"),
    34: ("GetBrandAdsParams", UPDATE + " f_s1:u16"),
    35: ("SpecialSearch", UPDATE + " str_70:str16 str_74:str16 str_78:str16 str_7c:str16 "
         "start_from_record:u16 f_84:boolean"),                                       # 0x10010880
    36: ("AuthRequest", UPDATE + " f_78:u64 f_80:u64 odigo_version:u16 f_b1:u8"),
    37: ("Reconnect", AUTH + " using_non_persistent_tcp:boolean tcp_p2p_port:u16 "
         "odigo_version:u16 const_false:boolean"),                                    # 0x100130c0
    # 41 (instant messages) is decoded by INSTANT below
    42: ("WirelessInstant", UPDATE + " str_70:str16 target_user_id:u32 f_78:u32 "
         "target_device:u8 forwarded:boolean test_message:boolean str_88:str8 "
         "str_8c:str8 str_90:str8 should_show_id:boolean str_98:str8"),               # 0x10013530
    45: ("CrudFriend", UPDATE + " f_short:u16 action:u8 friend_id:u64 group_id:u8 "
         "charset:u8 friend_name:str16 prev_group_id:u8"),                            # 0x10009fa0
    46: ("SynchronizeFriendList", UPDATE + " f_short:u16 f_78:u8 groups:friend_groups"),  # 0x1000c4e0
    47: ("CrudFriendGroup", UPDATE + " f_short:u16 action:u8 group_id:u8 charset:u8 "
         "group_name:str16"),                                                         # 0x10009a90
    48: ("GetNewFriendsDetails", REQUEST + " f_short:u16 f_b1:u8 friend_ids:[u32]"),   # 0x1000b9c0
    49: ("FriendsNotificationPushResponse", UPDATE + " status:u8"),  # answer to push 177 = 49 + 128
    65: ("PluginsVerification", UPDATE + " f_short:u16 plugins:[{Plugin}]"),          # 0x10013d50
}


# ---- the instant-message family (opcode 41) --------------------------
# One opcode, eleven classes chosen by the first body byte (the "kind").
# Layout: CNwBaseInstantMessage::Encode 0x10025d60, kind-specific private
# data from each class's EncodePrivateData. The sender block, font block
# and private block are all length-prefixed on the wire.
# `kind` is GetMessageType (+0x58): 1 Instant, 2 Url, 3 ChatRequest, 4 AddFriendRequest [V ctors read
# the bytes 01..04 at 0x10034928]. The real client's partner block is shorter than its length
# prefix says, so decode_message keeps what was read before it [V real log, I why].
INSTANT = (
    "kind:u8 encryption_kind:u16 origin_ip:u32 origin_port:u32 origin_message_id:u32 origin_user_id:u64 "
    "target_user_id:u64 f_s1:u16 from_mediator:boolean text_format:u8 text:instant_text "
    "partner_details:{PartnerDetails}/16 "
    "? font:{Font}/16 message_from_code:u8 message_from_text:blob16 "
    "send_to_user_id:u64 f_s2:u16 "
    "? more_brand_id:u16 "
    "? private:private"
)
_USER_RESPONSE = "response_code:u16 f_17c:u64"
# kind -> (class name, private-data fields)
INSTANT_KINDS: dict[int, tuple[str, str]] = {
    1: ("Instant", ""),
    2: ("Url", "url:str16 f_17c:boolean"),
    3: ("ChatRequest", "f_178:u32 f_17c:u64 f_180:u32"),
    4: ("AddFriendRequest", "friend_id:u64"),
    5: ("FileTransferRequest", "f_178:u32 f_17c:u64 files:[{File}]8 f_188:u32"),
    6: ("MoreInfo", "f_s1:u16"),
    13: ("VoiceChatRequest", "room_name:utf f_180:boolean"),
    16: ("PrivateChatRequest", "room_name:utf subject:utf greeting:utf f_188:u32"),
    **{k: ("UserResponse", _USER_RESPONSE) for k in (7, 8, 9, 10, 15)},
    **{k: ("ChatUserResponse", _USER_RESPONSE + " response_text:utf") for k in (14, 17, 18)},
    **{k: ("ServerMessage", "str_180:str16 f_178:boolean f_17c:u32 f_b1:u8")
       for k in (11, *range(50, 67))},
}


# ---- the few things the field language cannot say --------------------
def _instant_text(r: Reader, fields: dict) -> str:
    """UTF-8 when text_format is set, else ANSI. [I: the flag is text_format]"""
    return r.utf() if fields["text_format"] else r.str16()


def _instant_private(r: Reader, fields: dict) -> dict:
    """Kind-specific block behind a u16 length. Unknown kinds stay raw."""
    block = r.sub(r.u16())
    out: dict = {}
    if fields["kind"] in INSTANT_KINDS:
        decode_fields(INSTANT_KINDS[fields["kind"]][1], block, out)
    if block.remaining:
        out["unparsed"] = block.rest()
    return out


def _friend_groups(r: Reader, fields: dict) -> list:
    """Groups of (u16 count + entries), read while bytes remain: the outer
    loop has no length prefix on the wire. [V entries, I outer framing]"""
    groups = []
    while r.remaining >= 2:
        entries = []
        for _ in range(r.u16()):
            entry: dict = {}
            decode_fields(STRUCTS["SyncFriend"], r, entry)
            entries.append(entry)
        groups.append(entries)
    return groups


CUSTOM.update(instant_text=_instant_text, private=_instant_private,
              friend_groups=_friend_groups)
