"""Buddy/friend-list management request messages.

Field names recovered from the getters/setters in the binary where
available (GetAction, GetGroupID, GetCharset, GetPrevGroupID, GetFlag1);
the mapping of the individual bytes to those names is [I] unless noted.
"""

from __future__ import annotations

from ..buffer_reader import BufferReader
from ..details import CNwSynchronizeFriend
from .. import opcodes
from .base import CNwRequestMessage, CNwRequestUpdateMessage


class CNwCheckBuddiesMessage(CNwRequestMessage):
    """Opcode 22. [V OdigoMsg CNwCheckBuddiesMessage::Encode 0x10008cf0]"""

    opcode = opcodes.CHECK_BUDDIES

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_b1 = r.read_byte()        # [V order]
        self.buddy_id = r.read_long_long()  # +0x68 [V order, I name]


class CNwCrudBuddyMessage(CNwRequestMessage):
    """Opcode 20. [V OdigoMsg CNwCrudBuddyMessage::Encode 0x10009650]

    Both u64s are written with the 3-argument WriteLongLong overload:
    a 32-bit value widened to u64 with high dword 0. [V]
    """

    opcode = opcodes.CRUD_BUDDY

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.action = r.read_byte()        # +0x6c via SetAction [V name]
        self.f_74 = r.read_long_long()     # [V order]
        self.buddy_id = r.read_long_long()  # +0x70 [V order, I name]


class CNwCrudFriendGroupMessage(CNwRequestUpdateMessage):
    """Opcode 47. [V OdigoMsg CNwCrudFriendGroupMessage::Encode 0x10009a90]

    The leading u16 comes from a virtual call and could not be tied to a
    named getter; kept raw. [I]
    """

    opcode = opcodes.CRUD_FRIEND_GROUP

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_short = r.read_short()   # [V order, I] virtual-derived
        self.action = r.read_byte()     # +0x70 [I mapping]
        self.group_id = r.read_byte()   # +0x71 [I mapping]
        self.charset = r.read_byte()    # +0x72 [I mapping]
        self.group_name = r.read_string_bytes()  # +0x74, u16-len [V]


class CNwCrudFriendMessage(CNwRequestUpdateMessage):
    """Opcode 45. [V OdigoMsg CNwCrudFriendMessage::Encode 0x10009fa0]"""

    opcode = opcodes.CRUD_FRIEND

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_short = r.read_short()       # [V order, I] virtual-derived
        self.action = r.read_byte()         # +0x74 [I mapping]
        self.friend_id = r.read_long_long()  # +0x70 [V order, I name]
        self.group_id = r.read_byte()       # +0x75 [I mapping]
        self.charset = r.read_byte()        # +0x76 [I mapping]
        self.friend_name = r.read_string_bytes()  # +0x78, u16-len [V]
        self.prev_group_id = r.read_byte()  # +0x7c [I mapping]


class CNwFriendListMessage(CNwRequestUpdateMessage):
    """Opcode 29. u16 count, then count x u64 friend ids (3-argument
    WriteLongLong: high dword 0). [V OdigoMsg 0x1000a8d0]"""

    opcode = opcodes.FRIEND_LIST

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        count = r.read_short()
        self.friend_ids = [r.read_long_long() for _ in range(count)]  # [V]


class CNwFriendsNotificationPushResponseMessage(CNwRequestUpdateMessage):
    """Opcode 49 - the client's answer to push 177 (49 = 177 - 128).
    Single byte. [V OdigoMsg 0x1000b570]"""

    opcode = opcodes.FRIENDS_NOTIFICATION_PUSH_RESPONSE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.status = r.read_byte()  # [V order, I name]


class CNwGetNewFriendsDetailsMessage(CNwRequestMessage):
    """Opcode 48. u16 (virtual-derived), u8, u16 count, count x u32.
    [V OdigoMsg 0x1000b9c0]"""

    opcode = opcodes.GET_NEW_FRIENDS_DETAILS

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_short = r.read_short()  # [V order, I] virtual-derived
        self.f_b1 = r.read_byte()      # [V order]
        count = r.read_short()         # [V]
        self.friend_ids = [r.read_long() for _ in range(count)]  # [V] u32s


class CNwSynchronizeFriendListMessage(CNwRequestUpdateMessage):
    """Opcode 46. [V OdigoMsg 0x1000c4e0]

    Structure: u16 (virtual-derived, likely a group count [I]), u8, then
    groups of: u16 entry count + that many CNwSynchronizeFriend entries.
    The outer loop bound is the size of an internal array and is not
    separately length-prefixed, so groups are read while bytes remain.
    [V inner structure; outer framing I]
    """

    opcode = opcodes.SYNCHRONIZE_FRIEND_LIST

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_short = r.read_short()  # [V order, I]
        self.f_78 = r.read_byte()      # [V order]
        self.groups = []
        while r.remaining >= 2:
            count = r.read_short()
            entries = [CNwSynchronizeFriend.decode(r) for _ in range(count)]
            self.groups.append(entries)
