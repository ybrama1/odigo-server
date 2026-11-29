"""Query/action request messages: presence checks, user lookups, search,
offline messages, notes, ads reporting, plugin verification.
"""

from __future__ import annotations

from ..buffer_reader import BufferReader
from ..details import (
    CAdReportData,
    CChannelReportData,
    CGraphQuery,
    CPluginData,
    CStatReportData,
)
from .. import opcodes
from .base import CNwRequestMessage, CNwRequestUpdateMessage


class CNwCheckPresenceMessage(CNwRequestMessage):
    """Opcode 9. [V OdigoMsg CNwCheckPresenceMessage::Encode 0x100051c0;
    names from recovered setters]"""

    opcode = opcodes.CHECK_PRESENCE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.sequence = r.read_byte()   # +0x68 [V name]
        self.slot = r.read_byte()       # +0x69 [V name]
        self.protocol = r.read_string_bytes(short_length=True)  # +0x6c [V]
        self.host = r.read_string_bytes(short_length=True)      # +0x70 [V]
        self.file = r.read_string_bytes()                       # +0x74 [V] u16-len
        self.f_78 = r.read_long_long()  # [V] full 4-argument WriteLongLong


class CNwGetUserMessage(CNwRequestMessage):
    """Opcode 25. [V OdigoMsg CNwGetUserMessage::Encode]"""

    opcode = opcodes.GET_USER

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.target_user_id = r.read_long_long()  # +0x68 [V order, I name]
        self.f_70 = r.read_boolean()              # [V order]


class CNwGetUserNetDetailsMessage(CNwRequestMessage):
    """Opcode 31. No fields beyond the request base: the class has no
    exported Encode of its own (inherits CNwRequestMessage::Encode) and
    its class size equals the base. [V absence + class descriptor]"""

    opcode = opcodes.GET_USER_NET_DETAILS


class CNwChatPartnerQueryMessage(CNwRequestMessage):
    """Opcode 11. [V OdigoMsg CNwChatPartnerQueryMessage::Encode
    0x100042b0/0x100042cd]

    A rich search query; most field semantics did not survive in
    recoverable getters, so most fields keep wire-order names.
    """

    opcode = opcodes.CHAT_PARTNERS_QUERY

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_88 = r.read_boolean()                  # [V order]
        self.f_b1 = r.read_byte()                     # [V order]
        self.query_text = r.read_string_bytes(short_length=True)  # +0x90 [V]
        self.f_b2 = r.read_byte()                     # [V order] x4
        self.f_b3 = r.read_byte()
        self.f_b4 = r.read_byte()
        self.f_b5 = r.read_byte()
        self.f_7c = r.read_long()                     # [V order]
        self.f_80 = r.read_long_long()                # [V] full u64
        self.f_a8 = r.read_long_long()                # [V] full u64
        self.f_b6 = r.read_byte()                     # [V order] x5
        self.f_b7 = r.read_byte()
        self.f_b8 = r.read_byte()
        self.f_b9 = r.read_byte()
        self.f_ba = r.read_byte()
        self.f_9c = r.read_boolean()                  # [V order]
        self.f_s1 = r.read_short()                    # [V order] x3
        self.f_s2 = r.read_short()
        self.f_s3 = r.read_short()
        self.f_bb = r.read_byte()                     # [V order]
        count = r.read_short()                        # [V]
        # CChatPartnerQuery::GetBrandField per entry [V 0x1000449f]
        self.brand_fields = [r.read_byte() for _ in range(count)]


class CNwGraphQueryMessage(CNwRequestMessage):
    """Opcodes 10 and 18 (same class, opcode chosen per query type).
    [V OdigoMsg CNwGraphQueryMessage::Encode -> CGraphQuery::Encode
    0x1001e640, then two u16s]"""

    opcode = opcodes.STATISTICS_GRAPH_QUERY

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.query = CGraphQuery.decode(r)  # [V]
        self.f_s1 = r.read_short()          # [V order]
        self.f_s2 = r.read_short()          # [V order]


class CNwSpecialSearchMessage(CNwRequestUpdateMessage):
    """Opcode 35. Four u16-len ANSI strings + u16 + bool.
    [V OdigoMsg 0x10010880; GetStartFromRecord (+0x80) names the u16]"""

    opcode = opcodes.SPECIAL_SEARCH

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.str_70 = r.read_string_bytes()  # [V order] u16-len
        self.str_74 = r.read_string_bytes()  # [V order]
        self.str_78 = r.read_string_bytes()  # [V order]
        self.str_7c = r.read_string_bytes()  # [V order]
        self.start_from_record = r.read_short()  # +0x80 [V name]
        self.f_84 = r.read_boolean()             # [V order]


class CNwChatModeUpdateMessage(CNwRequestMessage):
    """Opcode 12. [V OdigoMsg 0x1000db80; GetMotivation/GetMood/
    GetUserStatus name three of the fields - mapping I]"""

    opcode = opcodes.CHAT_MODE_UPDATE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_b1 = r.read_byte()          # [V order]
        self.mood = r.read_byte()          # +0x6a [I mapping]
        self.f_b3 = r.read_byte()          # [V order]
        self.user_id_6c = r.read_long_long()  # +0x6c [V order]
        self.user_status = r.read_byte()   # +0x70 [I mapping]


class CNwGetOfflineMessage(CNwRequestUpdateMessage):
    """Opcode 32. [V OdigoMsg CNwGetOfflineMessage::Encode]"""

    opcode = opcodes.GET_OFFLINE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_70 = r.read_long()  # [V order]


class CNwSendOfflineMessage(CNwRequestUpdateMessage):
    """Opcode 33. [V OdigoMsg CNwSendOfflineMessage::Encode]

    The timestamp source depends on the client version (< 0x40a uses
    local time, else server time) but the wire field is the same u32.
    The trailing blob length comes from the preceding u16. [I length
    coupling]
    """

    opcode = opcodes.SEND_OFFLINE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.target_user_id = r.read_long_long()  # +0x70 [V order, I name]
        self.timestamp = r.read_long()            # [V]
        blob_len = r.read_short()                 # [V]
        self.message_blob = r.read_bytes(blob_len)  # +0x78 [I coupling]


class CNwCrudNoteMessage(CNwRequestUpdateMessage):
    """Opcode 19. [V OdigoMsg CNwCrudNoteMessage::Encode;
    GetNoteIndex (+0x80), GetExpireDate (+0x88)]"""

    opcode = opcodes.CRUD_NOTE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_b1 = r.read_byte()                          # [V order]
        self.note_index = r.read_byte()                    # +0x80 [I mapping]
        self.str_74 = r.read_string_bytes(short_length=True)  # [V] u8-len
        self.str_78 = r.read_string_bytes(short_length=True)  # [V]
        self.str_7c = r.read_string_bytes(short_length=True)  # [V]
        self.text = r.read_string_utf()                    # [V]
        self.expire_date = r.read_long_long()  # +0x88 [V name]


class CNwAdsUsageReportMessage(CNwRequestUpdateMessage):
    """Opcode 16. [V OdigoMsg CNwAdsUsageReportMessage::Encode;
    SetMachineId (+0x70..+0x7c), SetAdsReportData, SetStatisticsData,
    SetChannelsData]"""

    opcode = opcodes.ADS_USAGE_REPORT

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_78 = r.read_long_long()        # [V order]
        self.machine_id = r.read_long_long()  # +0x70 [V name]
        n = r.read_short()
        self.ad_reports = [CAdReportData.decode(r) for _ in range(n)]
        n = r.read_short()
        self.stat_reports = [CStatReportData.decode(r) for _ in range(n)]
        n = r.read_short()
        self.channel_reports = [CChannelReportData.decode(r) for _ in range(n)]


class CNwGetBrandAdsParamsMessage(CNwRequestUpdateMessage):
    """Opcode 34. Single u16. [V OdigoMsg CNwGetBrandAdsParamsMessage::Encode]"""

    opcode = opcodes.GET_BRAND_ADS_PARAMS

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_s1 = r.read_short()  # [V order]


class CNwPluginsVerificationMessage(CNwRequestUpdateMessage):
    """Opcode 65. u16 (virtual-derived), u16 count, count x CPluginData.
    [V OdigoMsg 0x10013d50]"""

    opcode = opcodes.PLUGINS_VERIFICATION

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_short = r.read_short()  # [V order, I] virtual-derived
        count = r.read_short()         # [V]
        self.plugins = [CPluginData.decode(r) for _ in range(count)]


class CNwWirelessInstantMessage(CNwRequestUpdateMessage):
    """Opcode 42. [V OdigoMsg CNwWirelessInstantMessage::Encode 0x10013530;
    names from SetTargetUserID/IsForwardedMessage/IsTestMessage/
    SetShouldShowID]"""

    opcode = opcodes.WIRELESS_INSTANT

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.str_70 = r.read_string_bytes()      # [V] u16-len
        self.target_user_id = r.read_long()      # +0x74 [V name] u32
        self.f_78 = r.read_long()                # [V order]
        self.target_device = r.read_byte()       # +0x7c [I mapping]
        self.forwarded = r.read_boolean()        # +0x80 [V name]
        self.test_message = r.read_boolean()     # +0x84 [V name]
        self.str_88 = r.read_string_bytes(short_length=True)  # [V] u8-len
        self.str_8c = r.read_string_bytes(short_length=True)  # [V]
        self.str_90 = r.read_string_bytes(short_length=True)  # [V]
        self.should_show_id = r.read_boolean()   # +0x94 [V name]
        self.str_98 = r.read_string_bytes(short_length=True)  # [V]
