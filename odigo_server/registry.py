"""Opcode registry: header + body -> message object.

Dispatch rules, verified against the inbound decoder in OdigoNetProt
(0x100025a0 family):

  1. header type byte 2 -> CNwAckMessage, 3 -> CNwNackMessage
     (ACK/NACK are selected by the type byte, not the opcode).
     [V OdigoNetProt 0x10002611-0x1000264b]
  2. opcode 41 -> instant family, subdispatched on the kind byte.
     [V OdigoNetProt 0x1000268c]
  3. opcode 24 -> IsAlive marker (no class exists in the client).
     [V OdigoEngineDll 0x100120cf]
  4. any other known request opcode -> its decoder class below.
  5. anything else -> CNwUnknownMessage, body kept raw.

Only REQUEST-direction decoders are registered: this package receives;
it never synthesizes responses.
"""

from __future__ import annotations

from .header import MessageHeader

from . import opcodes
from .messages.base import (
    CNwAckMessage,
    CNwIsAliveMessage,
    CNwMessage,
    CNwNackMessage,
    CNwUnknownMessage,
)
from .messages import session, friends, queries, instant

DECODERS: dict[int, type[CNwMessage]] = {
    opcodes.LOGIN: session.CNwLoginMessage,
    opcodes.LOGOUT: session.CNwLogoutMessage,
    opcodes.REGISTRATION: session.CNwRegistrationMessage,
    opcodes.POSITION_UPDATE: session.CNwPositionUpdateMessage,
    opcodes.CHECK_PRESENCE: queries.CNwCheckPresenceMessage,
    opcodes.STATISTICS_GRAPH_QUERY: queries.CNwGraphQueryMessage,
    opcodes.CHAT_PARTNERS_QUERY: queries.CNwChatPartnerQueryMessage,
    opcodes.CHAT_MODE_UPDATE: queries.CNwChatModeUpdateMessage,
    opcodes.DEMOGRAPHICS_UPDATE: session.CNwDemographicsChangeMessage,
    opcodes.ADS_USAGE_REPORT: queries.CNwAdsUsageReportMessage,
    opcodes.REALTIME_GRAPH_QUERY: queries.CNwGraphQueryMessage,
    opcodes.CRUD_NOTE: queries.CNwCrudNoteMessage,
    opcodes.CRUD_BUDDY: friends.CNwCrudBuddyMessage,
    opcodes.CHECK_BUDDIES: friends.CNwCheckBuddiesMessage,
    opcodes.USER_AWAY: session.CNwUserAwayMessage,
    opcodes.GET_USER: queries.CNwGetUserMessage,
    opcodes.KEEP_ALIVE: session.CNwKeepAliveMessage,
    opcodes.FRIEND_LIST: friends.CNwFriendListMessage,
    opcodes.USER_DETAILS_SYNC: session.CNwUserDetailsSyncMessage,
    opcodes.GET_USER_NET_DETAILS: queries.CNwGetUserNetDetailsMessage,
    opcodes.GET_OFFLINE: queries.CNwGetOfflineMessage,
    opcodes.SEND_OFFLINE: queries.CNwSendOfflineMessage,
    opcodes.GET_BRAND_ADS_PARAMS: queries.CNwGetBrandAdsParamsMessage,
    opcodes.SPECIAL_SEARCH: queries.CNwSpecialSearchMessage,
    opcodes.AUTH_REQUEST: session.CNwAuthRequestMessage,
    opcodes.RECONNECT: session.CNwReconnectMessage,
    opcodes.WIRELESS_INSTANT: queries.CNwWirelessInstantMessage,
    opcodes.CRUD_FRIEND: friends.CNwCrudFriendMessage,
    opcodes.SYNCHRONIZE_FRIEND_LIST: friends.CNwSynchronizeFriendListMessage,
    opcodes.CRUD_FRIEND_GROUP: friends.CNwCrudFriendGroupMessage,
    opcodes.GET_NEW_FRIENDS_DETAILS: friends.CNwGetNewFriendsDetailsMessage,
    opcodes.FRIENDS_NOTIFICATION_PUSH_RESPONSE:
        friends.CNwFriendsNotificationPushResponseMessage,
    opcodes.PLUGINS_VERIFICATION: queries.CNwPluginsVerificationMessage,
}


def decode_message(
    header: MessageHeader, body: bytes, charset: str = "cp1255"
) -> CNwMessage:
    """Build the message object for one decompressed, reassembled body."""
    if header.is_ack:                       # [V] type byte, not opcode
        return CNwAckMessage.from_body(header, body, charset)
    if header.is_nack:
        return CNwNackMessage.from_body(header, body, charset)
    if header.opcode == opcodes.INSTANT_MESSAGE and body:
        cls = instant.class_for_kind(body[0])   # [V] kind byte first
        return cls.from_body(header, body, charset)
    if header.opcode == opcodes.IS_ALIVE:
        return CNwIsAliveMessage.from_body(header, body, charset)
    cls = DECODERS.get(header.opcode)
    if cls is None:
        msg = CNwUnknownMessage.from_body(header, body, charset)
        msg.opcode = header.opcode
        return msg
    return cls.from_body(header, body, charset)
