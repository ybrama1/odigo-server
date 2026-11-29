"""Embedded detail structures shared by several messages.

Each class mirrors one helper struct from OdigoMsg.dll and decodes in the
original ENCODE order (what a server receives). Field names come from the
getters/setters recovered from the binary; where no name could be
recovered the field keeps its object offset and is marked [I].

Tolerant tails: several of these structures append fields depending on
the client version (the C++ code gates reads on a version counter and
jumps to the end when the version is too low - e.g. DecodeMsgOrder at
OdigoMsg 0x10018740). A server cannot always know the peer's version at
decode time, so optional tails are decoded in wire order while bytes
remain; whatever is left unparsed is preserved raw.
"""

from __future__ import annotations

from .buffer_reader import BufferReader
from .exceptions import MessageDecodingError


# ----------------------------------------------------------------------
class CBrowserData:
    """Embedded in PositionUpdate.
    [V OdigoMsg CBrowserData::Encode 0x10016270]
    Field semantics are not recoverable (no surviving getters); names
    keep the struct offsets. The struct carries the user's browser
    identity (the original client is IE-integrated).
    """

    @classmethod
    def decode(cls, r: BufferReader) -> "CBrowserData":
        d = cls()
        d.f_00 = r.read_byte()                          # [V order]
        d.str_08 = r.read_string_bytes(short_length=True)   # [V] u8-len
        d.str_0c = r.read_string_bytes(short_length=True)   # [V] u8-len
        d.str_10 = r.read_string_bytes()                    # [V] u16-len
        d.f_14 = r.read_long()                          # [V]
        d.f_1c = r.read_boolean()                       # [V]
        d.f_18 = r.read_boolean()                       # [V]
        d.f_20 = r.read_byte()                          # [V]
        d.f_21 = r.read_byte()                          # [V]
        d.str_24 = r.read_string_bytes(short_length=True)   # [V]
        d.str_28 = r.read_string_bytes(short_length=True)   # [V]
        d.str_2c = r.read_string_bytes()                    # [V]
        return d


class CFontAttributes:
    """Instant-message font block.
    [V OdigoMsg CFontAttributes::Encode 0x1001e180; getters: IsItalic
    (+0xc), IsBold (+0x10), GetCharSet (+0x1c)]
    """

    @classmethod
    def decode(cls, r: BufferReader) -> "CFontAttributes":
        f = cls()
        f.face = r.read_string_bytes(short_length=True)  # [V] u8-len
        f.size = r.read_byte()                           # [V order, I name]
        f.italic = r.read_boolean()                      # [V]
        f.bold = r.read_boolean()                        # [V]
        f.color = r.read_colorref()                      # [V]
        f.back_color = r.read_colorref()                 # [V order, I name]
        f.charset = r.read_short()                       # [I name]
        f.f_20 = r.read_long()                           # [V order]
        return f


class CCellDetails:
    """tagODIGO_CELLULAR_DETAILS writer at OdigoMsg 0x10017a40.
    [V order; names I - cellular operator/device identification]
    """

    @classmethod
    def decode(cls, r: BufferReader) -> "CCellDetails":
        d = cls()
        d.str_00 = r.read_string_bytes(short_length=True)
        d.str_04 = r.read_string_bytes(short_length=True)
        d.str_08 = r.read_string_bytes(short_length=True)
        d.str_0c = r.read_string_bytes(short_length=True)
        d.str_10 = r.read_string_bytes(short_length=True)
        d.f_14 = r.read_byte()
        d.f_15 = r.read_byte()
        d.f_16 = r.read_byte()
        count = r.read_short()
        d.entries = [(r.read_long(), r.read_byte()) for _ in range(count)]
        return d


class CChatPartnerDetails:
    """Sender details block carried by instant messages.

    Decoded in the EncodeMsgOrder wire order
    [V OdigoMsg CChatPartnerDetails::EncodeMsgOrder 0x100183f0,
    cross-checked against DecodeMsgOrder 0x10018740].
    """

    @classmethod
    def decode_msg_order(cls, r: BufferReader) -> "CChatPartnerDetails":
        d = cls()
        d.user_id = r.read_long_long()      # +0x10 [V]
        d.brand_id = r.read_short()         # [V]
        d.nickname = r.read_string_bytes(short_length=True)  # [V] u8-len
        d.f_38 = r.read_long_long()         # [V order, I] u64
        d.f_b1 = r.read_byte()              # [V order]
        d.f_b2 = r.read_byte()              # [V order]
        d.gender = r.read_byte()            # via GetGender/SetGender [V]
        d.f_b4 = r.read_byte()              # [V order]
        d.f_b5 = r.read_byte()              # [V order]
        d.f_b6 = r.read_byte()              # [V order]
        d.f_b7 = r.read_byte()              # [V order]
        d.f_4c = r.read_boolean()           # [V order]
        d.f_50 = r.read_boolean()           # [V order]
        d.f_60 = r.read_boolean()           # [V order]
        d.show_id = r.read_boolean()        # via IsShowId [V]
        d.behind_firewall = r.read_boolean()  # [V]
        d.f_short = r.read_short()          # [V order]
        d.f_20 = r.read_string_bytes(short_length=True)  # [V] u8-len
        d.picture = r.read_bytes_with_len(short_length=True)  # [V] u8-len
        # interests: u8 count, then count x u64
        # [V EncodeMsgOrder 0x10018566-0x100185a0]
        interest_count = r.read_byte()
        d.interests = [r.read_long_long() for _ in range(interest_count)]
        # ---- version-gated tail (DecodeMsgOrder gates each group on a
        # version level and jumps to the end when too old). Decoded in
        # wire order while bytes remain. [V order, gating I]
        d.has_tail = r.remaining > 0
        if r.remaining > 0:
            d.using_tcp = r.read_boolean()
            d.hide_ip = r.read_boolean()
            d.has_voice_chat = r.read_boolean()
            d.str_7c = r.read_string_bytes(short_length=True)
            d.str_80 = r.read_string_bytes(short_length=True)
            d.str_84 = r.read_string_bytes()
            d.f_short2 = r.read_short()
            d.f_90 = r.read_boolean()
            d.f_b8 = r.read_byte()
            dev_count = r.read_byte()  # published cell devices [I]
            d.published_devices = [r.read_byte() for _ in range(dev_count)]
            d.f_b9 = r.read_byte()
            d.f_88 = r.read_boolean()
        if r.remaining > 0:  # version >= 0x414 block [V order]
            d.str_64 = r.read_string_bytes()
            d.str_58 = r.read_string_bytes()
        d.trailing_raw = r.read_rest()
        return d


class CDemographicDetails:
    """User demographics, embedded in Registration and DemographicsChange.

    Layout follows CDemographicDetails::Decode (OdigoMsg 0x1001d290) -
    the linear, authoritative read order - cross-checked against
    CDemographicDetails::Encode (0x1001ced0). Registration always passes
    the "full" flag, so the free text is a UTF string here.
    [V order; some names I]

    Names recovered from CChatPartnerDetails getters (CDemographicDetails
    inherits CChatPartnerDetails - its Encode calls
    CChatPartnerDetails::GetGender/IsShowId/... on `this`).
    """

    @classmethod
    def decode_mandatory(cls, r: BufferReader) -> "CDemographicDetails":
        """The unconditional prefix only (through f_short2). Used by the
        Registration decoder, whose RSA tail has no length prefix and so
        needs a clean split point."""
        d = cls()
        d.first_name = r.read_string_bytes(short_length=True)  # [V]
        d.last_name = r.read_string_bytes(short_length=True)   # [V]
        d.age = r.read_byte()                                  # [V]
        interest_count = r.read_byte()                         # [V]
        d.interests = [r.read_long_long() for _ in range(interest_count)]  # [V]
        d.f_b1 = r.read_byte()              # [V order]
        d.f_b2 = r.read_byte()              # [V order]
        d.gender = r.read_byte()            # via GetGender [V]
        d.birthday = r.read_long_long()     # +0x38 [V]
        d.occupation = r.read_byte()        # [I name] (+0x30 in parent)
        d.zodiac = r.read_byte()            # [I name] (+0x31)
        d.family_status = r.read_byte()     # [I name] (+0x32)
        d.f_short = r.read_short()          # [V order]
        lang_count = r.read_byte()          # [V]
        d.languages = [r.read_byte() for _ in range(lang_count)]  # [V]
        d.free_text = r.read_string_utf()   # [V] registration passes flag=1
        d.f_4c = r.read_boolean()           # [V order]
        d.new_user = r.read_boolean()       # via IsNewUser [V]
        d.show_id = r.read_boolean()        # via IsShowId [V]
        d.f_64 = r.read_string_bytes()      # [V] u16-len
        d.f_60 = r.read_boolean()           # [V order]
        d.f_short2 = r.read_short()         # [V order]
        d.has_tail = False
        d.trailing_raw = b""
        return d

    @classmethod
    def decode(cls, r: BufferReader) -> "CDemographicDetails":
        d = cls.decode_mandatory(r)
        # ---- version-gated tail (Decode gates on version; Encode for
        # registration writes all of it). While bytes remain. [V order]
        d.has_tail = r.remaining > 0
        if r.remaining > 0:
            d.has_voice_chat = r.read_boolean()
            d.str_7c = r.read_string_bytes(short_length=True)
            d.str_80 = r.read_string_bytes(short_length=True)
            d.str_84 = r.read_string_bytes()
            d.hide_ip = r.read_boolean()
            d.str_a4 = r.read_string_bytes(short_length=True)
            d.const_true = r.read_boolean()  # Encode writes constant 1 [V]
            d.using_tcp = r.read_boolean()
        if r.remaining > 0:
            # registration-only block (Encode gates it on the same flag)
            d.new_password = r.read_bytes_with_len(short_length=True)  # [V]
            dev_count = r.read_byte()        # [V order, I] byte loop
            d.f_loop = [r.read_byte() for _ in range(dev_count)]
            d.str_b8 = r.read_string_bytes(short_length=True)  # [V]
        if r.remaining > 0:
            d.f_b9 = r.read_byte()                       # [V order]
            cell_len = r.read_short()                    # [V]
            cell_end = r.position + cell_len
            d.cell_details = CCellDetails.decode(r)      # [V 0x10017a40]
            if r.position < cell_end:  # defensive: keep alignment
                r.read_bytes(cell_end - r.position)
        if r.remaining >= 4:
            d.const_one = r.read_short()     # Encode writes constant 1 [V]
            d.client_version = r.read_short()  # [V]
        d.trailing_raw = r.read_rest()
        return d


# ----------------------------------------------------------------------
# Small repeated sub-structures
# ----------------------------------------------------------------------
class CNwSynchronizeFriend:
    """[V OdigoMsg CNwSynchronizeFriend::Encode 0x10015220; order]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CNwSynchronizeFriend":
        s = cls()
        s.action = r.read_byte()      # [I name]
        s.friend_id = r.read_long()   # [I name]
        s.group_id = r.read_byte()    # [I name]
        s.flag1 = r.read_byte()       # via GetFlag1 (+0xa) [V]
        return s


class CPluginData:
    """[V OdigoMsg CPluginData::Encode 0x100155c0]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CPluginData":
        p = cls()
        p.data_length = r.read_short()          # [V]
        p.name = r.read_string_bytes()          # [V] u16-len [I name]
        p.version = r.read_string_bytes()       # [V] u16-len [I name]
        p.guid = r.read_bytes_with_len()        # [V] u16-len, 16 bytes
        return p


class CAdReportData:
    """[V OdigoMsg CAdReportData::Encode 0x10015b50; names I]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CAdReportData":
        d = cls()
        d.f_00 = r.read_long()
        d.f_04 = r.read_long()
        d.f_08 = r.read_short()
        d.f_10 = r.read_long()
        d.f_14 = r.read_short()
        d.f_16 = r.read_short()
        return d


class CStatReportData:
    """[V OdigoMsg CStatReportData::Encode 0x10022a50; names I]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CStatReportData":
        d = cls()
        d.f_00 = r.read_long()
        d.f_04 = r.read_long()
        d.f_08 = r.read_short()
        d.f_10 = r.read_long()
        d.f_14 = r.read_long()
        return d


class CChannelReportData:
    """[V OdigoMsg CChannelReportData::Encode 0x10017c40; names I]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CChannelReportData":
        d = cls()
        d.f_00 = r.read_long()
        d.f_04 = r.read_long()
        d.f_08 = r.read_short()
        d.f_10 = r.read_long()
        d.f_14 = r.read_long()
        return d


class CParameterizedQuery:
    """[V OdigoMsg CParameterizedQuery::Encode 0x1001fe80; names I]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CParameterizedQuery":
        q = cls()
        q.f_b1 = r.read_byte()
        q.f_b2 = r.read_byte()
        q.f_b3 = r.read_byte()
        q.f_b4 = r.read_byte()
        q.f_0c = r.read_long()
        q.f_10 = r.read_long_long()
        return q


class CGraphQuery(CParameterizedQuery):
    """[V OdigoMsg CGraphQuery::Encode 0x1001e640; names I]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CGraphQuery":
        q = cls()
        base = CParameterizedQuery.decode(r)
        q.__dict__.update(base.__dict__)
        q.f_20 = r.read_long_long()
        q.f_18 = r.read_long_long()
        q.f_b5 = r.read_byte()
        q.f_2c = r.read_boolean()
        q.f_30 = r.read_boolean()
        return q


class CGraphQueryItem:
    """[V OdigoMsg CGraphQueryItem::Encode 0x1001ee30; names I]"""

    @classmethod
    def decode(cls, r: BufferReader) -> "CGraphQueryItem":
        it = cls()
        it.data_length = r.read_short()
        it.f_10 = r.read_float()
        it.f_14 = r.read_float()
        it.f_1c = r.read_bytes_with_len(short_length=True)
        it.f_1d = r.read_bytes_with_len(short_length=True)
        it.str_a = r.read_string_utf()
        it.str_b = r.read_string_utf()
        it.f_24 = r.read_long()
        it.f_28 = r.read_short()
        it.f_2c = r.read_boolean()
        return it


class CFileData:
    """[V OdigoMsg CFileData::EncodePrivateData 0x1001de40]

    file_size: WriteLongLong of a 32-bit value (3-argument overload,
    high dword written as 0). [V]
    """

    @classmethod
    def decode(cls, r: BufferReader) -> "CFileData":
        f = cls()
        f.file_name = r.read_string_bytes()   # [V] u16-len
        f.file_size = r.read_long_long()      # [V] u64, high dword = 0
        return f
