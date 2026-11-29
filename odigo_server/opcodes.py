"""Odigo 3.0 opcode constants (INwMessageCodes).

Every value below was re-verified against the exported data constants of
the original OdigoMsg.dll (see docs/PROTOCOL.md and the companion
odigo_opcodes.csv deliverable). Only the opcodes relevant to a server
that RECEIVES messages are given decoder classes; response/push opcodes
are listed for reference.

Response opcodes are always request + 128 (enforced by the engine at
OdigoEngineDll 0x1001177f, which subtracts 128).
"""

from __future__ import annotations

# --- system ---------------------------------------------------------
SYSTEM_MESSAGE = 0          # decoder returns NULL [V OdigoNetProt 0x10002bc5]
ACK_MESSAGE = 1             # signaled on the wire by header type byte = 2
NACK_MESSAGE = 2            # signaled on the wire by header type byte = 3

# --- client -> server requests --------------------------------------
LOGIN = 5
LOGOUT = 6
REGISTRATION = 7
POSITION_UPDATE = 8
CHECK_PRESENCE = 9
STATISTICS_GRAPH_QUERY = 10
CHAT_PARTNERS_QUERY = 11
CHAT_MODE_UPDATE = 12
DEMOGRAPHICS_UPDATE = 15
ADS_USAGE_REPORT = 16
REALTIME_GRAPH_QUERY = 18
CRUD_NOTE = 19
CRUD_BUDDY = 20
CHECK_BUDDIES = 22
USER_AWAY = 23
IS_ALIVE = 24   # no message class exists; engine skips it (ping)
GET_USER = 25
KEEP_ALIVE = 27
FRIEND_LIST = 29
USER_DETAILS_SYNC = 30
GET_USER_NET_DETAILS = 31
GET_OFFLINE = 32
SEND_OFFLINE = 33
GET_BRAND_ADS_PARAMS = 34
SPECIAL_SEARCH = 35
AUTH_REQUEST = 36
RECONNECT = 37
INSTANT_MESSAGE = 41        # 11 classes, subdispatched on the kind byte
WIRELESS_INSTANT = 42
CRUD_FRIEND = 45
SYNCHRONIZE_FRIEND_LIST = 46
CRUD_FRIEND_GROUP = 47
GET_NEW_FRIENDS_DETAILS = 48
FRIENDS_NOTIFICATION_PUSH_RESPONSE = 49   # client ACK to push 177
PLUGINS_VERIFICATION = 65

# --- response base ---------------------------------------------------
RESPONSE_BASE = 128         # response opcode = request opcode + 128
INSTANT_RESPONSE = 169      # 41 + 128; 3 response classes by kind byte

MAX_OPCODE = 255            # bounds check sentinel [V OdigoNetProt 0x10001783]

REQUEST_NAMES = {
    LOGIN: "Login",
    LOGOUT: "Logout",
    REGISTRATION: "Registration",
    POSITION_UPDATE: "PositionUpdate",
    CHECK_PRESENCE: "CheckPresence",
    STATISTICS_GRAPH_QUERY: "StatisticsGraphQuery",
    CHAT_PARTNERS_QUERY: "ChatPartnersQuery",
    CHAT_MODE_UPDATE: "ChatModeUpdate",
    DEMOGRAPHICS_UPDATE: "DemographicsUpdate",
    ADS_USAGE_REPORT: "AdsUsageReport",
    REALTIME_GRAPH_QUERY: "RealtimeGraphQuery",
    CRUD_NOTE: "CrudNote",
    CRUD_BUDDY: "CrudBuddy",
    CHECK_BUDDIES: "CheckBuddies",
    USER_AWAY: "UserAway",
    IS_ALIVE: "IsAlive",
    GET_USER: "GetUser",
    KEEP_ALIVE: "KeepAlive",
    FRIEND_LIST: "FriendList",
    USER_DETAILS_SYNC: "UserDetailsSync",
    GET_USER_NET_DETAILS: "GetUserNetDetails",
    GET_OFFLINE: "GetOffline",
    SEND_OFFLINE: "SendOffline",
    GET_BRAND_ADS_PARAMS: "GetBrandAdsParams",
    SPECIAL_SEARCH: "SpecialSearch",
    AUTH_REQUEST: "AuthRequest",
    RECONNECT: "Reconnect",
    INSTANT_MESSAGE: "InstantMessage",
    WIRELESS_INSTANT: "WirelessInstant",
    CRUD_FRIEND: "CrudFriend",
    SYNCHRONIZE_FRIEND_LIST: "SynchronizeFriendList",
    CRUD_FRIEND_GROUP: "CrudFriendGroup",
    GET_NEW_FRIENDS_DETAILS: "GetNewFriendsDetails",
    FRIENDS_NOTIFICATION_PUSH_RESPONSE: "FriendsNotificationPushResponse",
    PLUGINS_VERIFICATION: "PluginsVerification",
}


def request_name(opcode: int) -> str:
    return REQUEST_NAMES.get(opcode, f"Unknown({opcode})")
