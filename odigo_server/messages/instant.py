"""Instant message family (opcode 41).

One opcode, eleven classes, chosen by the first body byte (the kind
byte). The full kind-byte map was verified against the inbound
subdispatch in OdigoNetProt 0x1000268c and the exported kind constants
CNwBaseInstantMessage::m_skb*:

    1  Instant            6  MoreInfo           14/17/18 ChatUserResponse
    2  Url                7/8/9/10/15 UserResponse     16 PrivateChatRequest
    3  ChatRequest       11 + 50..66 ServerMessage
    4  AddFriendRequest  13  VoiceChatRequest
    5  FileTransferRequest

Body layout follows CNwBaseInstantMessage::Encode (OdigoMsg 0x10025d60).
The partner-details block is length-prefixed on the wire and decoded from
its own bounded sub-reader, which is what makes the version-gated tails
of CChatPartnerDetails safe to read "while bytes remain".
"""

from __future__ import annotations

from ..buffer_reader import BufferReader
from ..details import CChatPartnerDetails, CFileData, CFontAttributes
from .. import opcodes
from .base import CNwMessage

# verified kind-byte constants [V OdigoMsg m_skb* data exports]
KIND_INSTANT = 1
KIND_URL = 2
KIND_CHAT_REQUEST = 3
KIND_ADD_FRIEND_REQUEST = 4
KIND_FILE_TRANSFER_REQUEST = 5
KIND_MORE_INFO = 6
KINDS_USER_RESPONSE = (7, 8, 9, 10, 15)
KIND_SERVER_MESSAGE = 11
KINDS_SERVER_MESSAGE = (11, *range(50, 67))
KIND_VOICE_CHAT_REQUEST = 13
KINDS_CHAT_USER_RESPONSE = (14, 17, 18)
KIND_PRIVATE_CHAT_REQUEST = 16

KIND_NAMES = {
    1: "Instant", 2: "Url", 3: "ChatRequest", 4: "AddFriendRequest",
    5: "FileTransferRequest", 6: "MoreInfo", 7: "ResponseRequest",
    8: "ResponseDecline", 9: "FriendAccept", 10: "FriendDecline",
    11: "ServerMessage", 13: "VoiceChatRequest", 14: "VoiceChatAccept",
    15: "VoiceChatDecline", 16: "PrivateChatRequest",
    17: "PrivateChatAccept", 18: "PrivateChatDecline",
    **{k: f"ServerMessage({k})" for k in range(50, 67)},
}


class CNwBaseInstantMessage(CNwMessage):
    """[V OdigoMsg CNwBaseInstantMessage::Encode 0x10025d60]

    Names recovered: GetMessageType/SetMessageType (+0x58),
    SetOriginPort (+0x68), IsFromMediator (+0x78),
    GetTextFormat/SetTextFormat (+0x5c), GetSendToUserId (+0x154),
    GetMessageFromCode (+0x146), GetMessageFromText (+0x148),
    GetQueuedMsgID (+0x160), GetOdigoVersion (+0x144).

    Text encoding branch: Encode writes a WriteStringUtf when an internal
    flag is set and a u16-length ANSI string otherwise. The byte
    immediately before the text is inferred to be that flag. [I branch]
    """

    opcode = opcodes.INSTANT_MESSAGE
    kind: int = KIND_INSTANT

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.kind = r.read_byte()              # [V] subdispatch key
        self.message_type = r.read_short()     # +0x58 [I mapping]
        self.f_64 = r.read_long()              # [V order]
        self.origin_port = r.read_long()       # +0x68 [I mapping]
        self.f_6c = r.read_long()              # [V order]
        self.f_74 = r.read_long_long()         # [V] 3-arg overload, high=0
        self.target_user_id = r.read_long_long()  # +0x70 [V order, I name]
        self.f_s1 = r.read_short()             # [V order]
        self.from_mediator = r.read_boolean()  # +0x78 [I mapping]
        self.text_format = r.read_byte()       # +0x5c [I mapping/branch]
        if self.text_format != 0:              # [I branch condition]
            self.text = r.read_string_utf()
        else:
            self.text = r.read_string_bytes()  # u16-len ANSI
        # length-prefixed partner details [V 0x10025f10]
        partner_len = r.read_short()
        sub = BufferReader(r.read_bytes(partner_len), r.charset)
        self.partner_details = CChatPartnerDetails.decode_msg_order(sub)
        # version tail: always written by this client build (the version
        # check at 0x10025f2f only toggles a flags bit; both paths reach
        # the font block). Decoded while bytes remain. [V order]
        if r.remaining > 0:
            font_len = r.read_short()
            font_end = r.position + font_len
            self.font = CFontAttributes.decode(r)  # [V 0x10025f7f]
            if r.position < font_end:  # defensive alignment
                r.read_bytes(font_end - r.position)
            self.message_from_code = r.read_byte()       # +0x146 [I]
            self.message_from_text = r.read_bytes_with_len()  # +0x148 [V]
            self.send_to_user_id = r.read_long_long()    # +0x154 [V name]
            self.f_s2 = r.read_short()                   # [V order]
        if r.remaining > 0:
            # EncodeMoreData appends the brand id [V OdigoMsg 0x100263c0]
            self.more_brand_id = r.read_short()
        if r.remaining > 0:
            # private data length + kind-specific payload [V 0x10025ffd,
            # virtual EncodePrivateData at 0x1002600e]
            priv_len = r.read_short()
            priv = BufferReader(r.read_bytes(priv_len), r.charset)
            self._decode_private(priv)
            self.private_trailing_raw = priv.read_rest()

    def _decode_private(self, r: BufferReader) -> None:
        """Kind-specific tail. Base / plain Instant: empty
        (CNwBaseInstantMessage::EncodePrivateData is a bare ret).
        [V OdigoMsg 0x10026420]"""
        self.private_raw = b""


class CNwInstantMessage(CNwBaseInstantMessage):
    """Kind 1 - plain text instant message. No private data."""
    kind = KIND_INSTANT


class CNwUrlMessage(CNwBaseInstantMessage):
    """Kind 2. [V EncodePrivateData 0x10028f70]"""
    kind = KIND_URL

    def _decode_private(self, r: BufferReader) -> None:
        self.url = r.read_string_bytes()      # [V] u16-len
        self.f_17c = r.read_boolean()         # [V order]


class CNwChatRequestMessage(CNwBaseInstantMessage):
    """Kind 3. [V EncodePrivateData 0x100269e0]"""
    kind = KIND_CHAT_REQUEST

    def _decode_private(self, r: BufferReader) -> None:
        self.f_178 = r.read_long()        # [V order]
        self.f_17c = r.read_long_long()   # [V] 3-arg overload
        self.f_180 = r.read_long()        # [V order]


class CNwAddFriendRequestMessage(CNwBaseInstantMessage):
    """Kind 4. [V EncodePrivateData 0x10024c20]"""
    kind = KIND_ADD_FRIEND_REQUEST

    def _decode_private(self, r: BufferReader) -> None:
        self.friend_id = r.read_long_long()  # +0x178 [V order, I name]


class CNwFileTransferRequestMessage(CNwBaseInstantMessage):
    """Kind 5. [V EncodePrivateData 0x10027550 +
    CFileData::EncodePrivateData 0x1001de40]"""
    kind = KIND_FILE_TRANSFER_REQUEST

    def _decode_private(self, r: BufferReader) -> None:
        self.f_178 = r.read_long()        # [V order]
        self.f_17c = r.read_long_long()   # [V] 3-arg overload
        count = r.read_byte()             # [V order]
        self.files = [CFileData.decode(r) for _ in range(count)]
        self.f_188 = r.read_long()        # [V order]


class CNwMoreInfoMessage(CNwBaseInstantMessage):
    """Kind 6. Single u16. [V EncodePrivateData 0x10027bd0]"""
    kind = KIND_MORE_INFO

    def _decode_private(self, r: BufferReader) -> None:
        self.f_s1 = r.read_short()  # [V order]


class CNwUserResponseMessage(CNwBaseInstantMessage):
    """Kinds 7/8/9/10/15. [V EncodePrivateData 0x100292b0]"""
    kind = KINDS_USER_RESPONSE[0]

    def _decode_private(self, r: BufferReader) -> None:
        self.response_code = r.read_short()  # [V order, I name]
        self.f_17c = r.read_long_long()      # [V] 3-arg overload


class CNwChatUserResponseMessage(CNwUserResponseMessage):
    """Kinds 14/17/18 = UserResponse + UTF string.
    [V EncodePrivateData 0x10027160 -> base + WriteStringUtf]"""
    kind = KINDS_CHAT_USER_RESPONSE[0]

    def _decode_private(self, r: BufferReader) -> None:
        super()._decode_private(r)
        self.response_text = r.read_string_utf()  # [V]


class CNwServerMessage(CNwBaseInstantMessage):
    """Kinds 11 and 50..66 (server-originated alerts).
    [V EncodePrivateData 0x10028b60]"""
    kind = KIND_SERVER_MESSAGE

    def _decode_private(self, r: BufferReader) -> None:
        self.str_180 = r.read_string_bytes()  # [V] u16-len
        self.f_178 = r.read_boolean()         # [V order]
        self.f_17c = r.read_long()            # [V order]
        self.f_b1 = r.read_byte()             # [V order]


class CNwChatRoomRequestMessage(CNwBaseInstantMessage):
    """Base for chat-room requests: UTF room name.
    [V EncodePrivateData 0x10026da0]"""

    def _decode_private(self, r: BufferReader) -> None:
        self.room_name = r.read_string_utf()  # [V]


class CNwPrivateChatRequestMessage(CNwChatRoomRequestMessage):
    """Kind 16. [V EncodePrivateData 0x100286d0]"""
    kind = KIND_PRIVATE_CHAT_REQUEST

    def _decode_private(self, r: BufferReader) -> None:
        super()._decode_private(r)               # room name [V]
        self.subject = r.read_string_utf()       # [V order, I name]
        self.greeting = r.read_string_utf()      # [V order, I name]
        self.f_188 = r.read_long()               # [V order]


class CNwVoiceChatRequestMessage(CNwChatRoomRequestMessage):
    """Kind 13. [V EncodePrivateData 0x10029ab0]"""
    kind = KIND_VOICE_CHAT_REQUEST

    def _decode_private(self, r: BufferReader) -> None:
        super()._decode_private(r)          # room name [V]
        self.f_180 = r.read_boolean()       # [V order]


# kind byte -> class [V OdigoNetProt 0x1000268c subdispatch]
def class_for_kind(kind: int) -> type[CNwBaseInstantMessage]:
    if kind == KIND_INSTANT:
        return CNwInstantMessage
    if kind == KIND_URL:
        return CNwUrlMessage
    if kind == KIND_CHAT_REQUEST:
        return CNwChatRequestMessage
    if kind == KIND_ADD_FRIEND_REQUEST:
        return CNwAddFriendRequestMessage
    if kind == KIND_FILE_TRANSFER_REQUEST:
        return CNwFileTransferRequestMessage
    if kind == KIND_MORE_INFO:
        return CNwMoreInfoMessage
    if kind in KINDS_USER_RESPONSE:
        return CNwUserResponseMessage
    if kind in KINDS_CHAT_USER_RESPONSE:
        return CNwChatUserResponseMessage
    if kind in KINDS_SERVER_MESSAGE:
        return CNwServerMessage
    if kind == KIND_PRIVATE_CHAT_REQUEST:
        return CNwPrivateChatRequestMessage
    if kind == KIND_VOICE_CHAT_REQUEST:
        return CNwVoiceChatRequestMessage
    return CNwBaseInstantMessage  # unknown kind: base fields + raw tail
