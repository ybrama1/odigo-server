# Odigo 3.0 Wire Protocol (server-receiving side)

Reverse-engineered from the original 2001 client binaries:

| Module | Role |
| --- | --- |
| OdigoNet.dll | sockets + HTTP tunnel (CTcpNetConnection) |
| OdigoZ.dll | zlib 1.1.3 (statically linked) |
| OdigoNetProt.dll | decoder dispatch, compression flag, fragment reassembly |
| OdigoMsg.dll | message classes (every Encode/Decode exported) |
| OdigoSec.dll | RSA (registration key material only) |
| OdigoEngineDll.dll | engine dispatch (response = request + 128) |

Marks: **[V]** = verified in the disassembly (address given). **[I]** =
inferred (documented, no direct binary proof).

## 1. Transport: HTTP tunnel [V]

Every message travels as the body of an HTTP/1.0 POST on a persistent
TCP connection (OdigoNet CTcpNetConnection::SendRequest /
ExtractMessage 0x10005280):

```
POST http://<host>:<port> HTTP/1.0\r\n
Accept: application/octet-stream\n
User-Agent: Mozilla/4.0 (compatible; MSIE 5.0; Windows NT)\n
Proxy-Connection: Keep-Alive\n
Content-type: application/octet-stream\n
Content-length: <n>\n
\n
<n bytes: exactly one message buffer>
```

Line endings are mixed (\r\n request line, \n headers). The body is
exactly one message buffer; multiple POSTs share one socket. The client
parses replies by scanning for "200 OK" and a case-insensitive
"content-length: ". This package only reads requests and never replies.

## 2. Message header (11 bytes, big-endian) [V]

CNwMessage::Encode 0x1002b5f0 / Decode 0x1002b760:

| offset | size | field |
| --- | --- | --- |
| 0 | 2 | opcode u16. Bit 7 of byte 0 = compression flag (below) |
| 2 | 1 | type/version: 0x43 normal; 2 = ACK; 3 = NACK |
| 3 | 4 | message id u32 |
| 7 | 2 | fragment seq u16 (<= 0x14) |
| 9 | 2 | fragment total_seq u16 (<= 0x14) |

* ACK/NACK are selected by the **type byte**, not by the opcode:
  the decoder peeks ReadUnsignedShort + ReadByte and compares against
  CNwMessage::m_sAck (=2) / m_sNack (=3).
  [V OdigoNetProt 0x10002611-0x1000264b; constants are data exports]
* seq/total_seq > 0x14 -> CNwMessageDecodingException. [V 0x1002b760]

## 3. Compression [V]

If bit 7 of header byte 0 is set, everything after the header is a
standard zlib stream (OdigoZ = zlib 1.1.3). The receiver clears the bit
after decompression. [V OdigoNetProt 0x1000184b-0x10001926]
Python: `zlib.decompress(payload)`.

## 4. Fragmentation [V / I]

total_seq > 1 (max 20): fragments share msg_id and are tracked by seq in
a bitset [V OdigoNetProt 0x100017aa-0x10001816]. Reassembly =
concatenate payloads in seq order [I].

## 5. Primitives [V]

All integers big-endian (CBufferReader, all bounds-checked, throws
CNwMessageDecodingException):

| reader | wire |
| --- | --- |
| ReadByte | u8 |
| ReadShort | u16 BE |
| ReadInt / ReadLong | u32 BE (identical, ICF-folded) |
| ReadLongLong | u64 BE, high dword first |
| ReadBoolean | 1 byte; True iff == 1 |
| ReadFloat | u32 BE bit pattern (WriteFloat forwards to WriteLong, 0x10017490) |
| ReadColorref | u32 BE then `((raw>>16)&0xFF) | ((raw&0xFFFF)<<8)` (0x100167d0) |
| ReadStringBytes(flag) | flag!=0 -> u8 len, else u16 len; raw ANSI bytes |
| ReadStringUtf | u16 byte-len, UTF-8 payload |
| ReadBytesWithLen(flag) | u8/u16 len + bytes |

ANSI strings are raw bytes; the client interprets them in the local ANSI
code page (windows-1255 for the Israeli user base). [I] - the package
exposes it as a configurable charset.

`WriteLongLong` has two overloads; the 3-argument one writes a 32-bit
value as u64 with high dword 0. Seen in CrudBuddy, FriendList,
BaseInstant fields. [V 0x10017470]

## 6. Class hierarchy [V]

Verified via the classCNw* descriptors (sizes in parentheses):

```
CNwMessage (0x58)
+-- CNwRequestMessage (0x68)            user_id u64, brand_id u16
|   +-- CNwRequestUpdateMessage (0x70)  update_id u64
|   |   +-- CNwAuthenticatedRequestMessage (0x88)
|   |   |                               u64(+0x80), u64(+0x78),
|   |   |                               u8 pwd_len, password bytes
|   |   +-- Login / Logout / PositionUpdate / KeepAlive / AuthRequest /
|   |       AdsUsageReport / GetBrandAdsParams / CrudNote / GetOffline /
|   |       SendOffline / CrudFriendGroup / CrudFriend / FriendList /
|   |       FriendsNotificationPushResponse / SynchronizeFriendList /
|   |       UserAway / SpecialSearch / WirelessInstant /
|   |       PluginsVerification
|   |   +-- CNwRegistrationMessage (0x180)
|   |   |   via CNwDemographicsChangeMessage (0x170)
|   |   +-- CNwUserDetailsSyncMessage (0x88), CNwReconnectMessage (0x90)
|   +-- CheckPresence / GetUser / GetUserNetDetails / ChatPartnerQuery /
|       GraphQuery / CheckBuddies / CrudBuddy / ChatModeUpdate /
|       GetNewFriendsDetails
+-- CNwResponseMessage (0x60)           response_to_id u32
|   +-- CNwAckMessage (0x68)            u8, target_user_id u64
|   +-- CNwNackMessage (0x70)           u8, reason str8, target u64
+-- CNwBaseInstantMessage (0x178)       see section 8
    +-- Url/AddFriend/MoreInfo/UserResponse (0x180)
    +-- FileTransferRequest (0x190), ServerMessage (0x188)
    +-- ChatRoomRequest (0x180) -> PrivateChatRequest (0x190),
        VoiceChatRequest (0x188)
    +-- UserResponse -> ChatUserResponse (0x188)
```

**Encode is the wire truth for receiving.** The client's own Decode
functions carry version skew: RequestMessage::Decode reads user_id as
u32 while Encode writes u64; Login::Decode reads two extra u64s and one
extra u16; Ack::Decode reads a u32 target where Ack::Encode writes
u8 + u64. Every decoder in this package follows the Encode order.

## 7. Request opcodes (client -> server) [V]

From INwMessageCodes data exports; dead entries (no class, never
referenced in this build) omitted: 14, 17, 21, 26, 28, 40.

| op | message | class |
| --- | --- | --- |
| 5 | Login | CNwLoginMessage |
| 6 | Logout | CNwLogoutMessage (no extra fields) |
| 7 | Registration | CNwRegistrationMessage (+ raw RSA tail) |
| 8 | PositionUpdate | CNwPositionUpdateMessage |
| 9 | CheckPresence | CNwCheckPresenceMessage |
| 10 | StatisticsGraphQuery | CNwGraphQueryMessage |
| 11 | ChatPartnersQuery | CNwChatPartnerQueryMessage |
| 12 | ChatModeUpdate | CNwChatModeUpdateMessage |
| 15 | DemographicsUpdate | CNwDemographicsChangeMessage |
| 16 | AdsUsageReport | CNwAdsUsageReportMessage |
| 18 | RealtimeGraphQuery | CNwGraphQueryMessage |
| 19 | CrudNote | CNwCrudNoteMessage |
| 20 | CrudBuddy | CNwCrudBuddyMessage |
| 22 | CheckBuddies | CNwCheckBuddiesMessage |
| 23 | UserAway | CNwUserAwayMessage |
| 24 | IsAlive | no class exists; marker only [V OdigoEngineDll 0x100120cf] |
| 25 | GetUser | CNwGetUserMessage |
| 27 | KeepAlive | CNwKeepAliveMessage |
| 29 | FriendList | CNwFriendListMessage |
| 30 | UserDetailsSync | CNwUserDetailsSyncMessage (no extra fields) |
| 31 | GetUserNetDetails | CNwGetUserNetDetailsMessage (no extra fields) |
| 32 | GetOffline | CNwGetOfflineMessage |
| 33 | SendOffline | CNwSendOfflineMessage |
| 34 | GetBrandAdsParams | CNwGetBrandAdsParamsMessage |
| 35 | SpecialSearch | CNwSpecialSearchMessage |
| 36 | AuthRequest | CNwAuthRequestMessage |
| 37 | Reconnect | CNwReconnectMessage |
| 41 | InstantMessage | 11 classes by kind byte (section 8) |
| 42 | WirelessInstant | CNwWirelessInstantMessage |
| 45 | CrudFriend | CNwCrudFriendMessage |
| 46 | SynchronizeFriendList | CNwSynchronizeFriendListMessage |
| 47 | CrudFriendGroup | CNwCrudFriendGroupMessage |
| 48 | GetNewFriendsDetails | CNwGetNewFriendsDetailsMessage |
| 49 | FriendsNotificationPushResponse | client ACK to push 177 |
| 65 | PluginsVerification | CNwPluginsVerificationMessage |

Response opcodes are request + 128 [V OdigoEngineDll 0x1001177f].
This package registers no response decoders (receive-only scope).

## 8. Instant family (opcode 41) [V]

First body byte = kind. Subdispatch verified at OdigoNetProt 0x1000268c
against the m_skb* exported constants:

| kind | class |
| --- | --- |
| 1 | CNwInstantMessage |
| 2 | CNwUrlMessage |
| 3 | CNwChatRequestMessage |
| 4 | CNwAddFriendRequestMessage |
| 5 | CNwFileTransferRequestMessage |
| 6 | CNwMoreInfoMessage |
| 7, 8, 9, 10, 15 | CNwUserResponseMessage |
| 11, 50..66 | CNwServerMessage |
| 13 | CNwVoiceChatRequestMessage |
| 14, 17, 18 | CNwChatUserResponseMessage |
| 16 | CNwPrivateChatRequestMessage |

Common body (CNwBaseInstantMessage::Encode 0x10025d60), after the 11-byte
header:

```
u8   kind
u16  message_type            (+0x58, mapping I)
u32  f_64                    [V order]
u32  origin_port             (+0x68, mapping I)
u32  f_6c                    [V order]
u64  f_74                    (3-arg WriteLongLong, high 0)
u64  target_user_id          (+0x70, name I)
u16  f_s1                    [V order]
bool from_mediator           (+0x78, mapping I)
u8   text_format             (+0x5c; !=0 -> text is UTF [I branch])
text StringUtf / StringBytes(u16)
u16  partner_details_length  [V 0x10025f10]
     CChatPartnerDetails (EncodeMsgOrder 0x100183f0, length-bounded)
u16  font_length + CFontAttributes (0x1001e180)
u8   message_from_code       (+0x146, I)
blob message_from_text       (+0x148, u16-len)
u64  send_to_user_id         (+0x154)
u16  f_s2
u16  more_brand_id           (EncodeMoreData 0x100263c0)
u16  private_data_length
     kind-specific private data (EncodePrivateData per kind)
```

The font tail is written unconditionally by this build: the version
check at 0x10025f2f only toggles a flags bit; both paths reach the font
block. [V] Private data is length-prefixed, so unknown kinds degrade to
raw bytes safely.

## 9. CDemographicDetails [V]

Registration (7) and DemographicsUpdate (15) carry CDemographicDetails
(Encode 0x1001ced0, Decode 0x1001d290; the class inherits
CChatPartnerDetails). Decode order:

```
str8 first_name, str8 last_name, u8 age
u8 interest_count, count x u64 interests
u8, u8, u8 gender
u64 birthday
u8 occupation[I], u8 zodiac[I], u8 family_status[I]
u16 f_short
u8 language_count, count x u8 languages
utf  free_text                 (registration passes flag=1)
bool f_4c, bool new_user, bool show_id
str16 f_64
bool f_60
u16  f_short2
-- version-gated tail (registration writes all of it):
bool has_voice_chat, str8, str8, str16, bool hide_ip, str8,
bool (const 1), bool using_tcp
blob(u8-len) new_password, u8 count + bytes, str8
u8, u16 cell_details_len, CCellDetails
u16 (const 1), u16 client_version
```

CCellDetails (writer 0x10017a40): 5 x str8, 3 x u8, u16 count,
count x (u32, u8).

Registration additionally appends an RSA-encrypted DefenseData block
[VOdigoMsg CNwRegistrationMessage::Encode; RSA path OdigoNetProt
0x1000179d]. The block is not length-prefixed; the decoder tries the
full demographics layout, rolls back to the mandatory prefix on
failure, and keeps the RSA block raw. [I boundary]

## 10. Known gaps (honest list)

* Several u16 fields derive from virtual calls (GetDataLength-style)
  in CrudFriendGroup / CrudFriend / GetNewFriendsDetails /
  SynchronizeFriendList / PluginsVerification encodes; kept as raw
  u16, marked [I].
* ChatPartnerQuery (11) has ~20 wire fields with no recoverable names;
  decoded in verified order with wire-position names.
* Instant text encoding branch flag: byte before the text is inferred
  to select UTF vs ANSI. [I]
* Fragment concatenation order (seq order) is inferred. [I]
* The two u64 auth fields (+0x78/+0x80) have no recoverable names. [I]
* SendOffline message-blob length is taken from the preceding u16. [I]

## Transport framing (added)

OdigoNet is TCP only (no `sendto`/`recvfrom` imports); "CUdpManager" is a
misnomer. Two modes, chosen by the client's connection preference
(`CTcpNetConnection::SetNetworkParams`, OdigoNet 0x100042e0) [V]:

* **Persistent TCP**, port `Network.OdigoPort` (2562). Frame sent by
  `SendData` (0x100046c0) [V]: `0x4F | u16BE 1 | u16BE length | message`.
  Reader `PersistentListener` (0x10004a80) uses the same layout; frame type
  `0x48` ('H') is handled there, meaning inferred. Length limit: sum + 6
  < 0x2000 [V].
* **HTTP tunnel**, port `Network.OdigoTcpPort` (80), HTTP POST
  (`SendHttpData`, 0x10004750) [V].

The server detects the mode from the first byte (`0x4F` vs `P`).

## Server selection (added)

`CTcpNetConnection::Create` (0x10003ec0) resolves `Network.OdigoRTServer`
(inet_addr, then gethostbyname). If that fails it uses
`Network.OdigoRTServerIp` and stores it back [V]. Values come from
`Config\pen`: u16 LE count, then per entry u8 keylen, base64 key, u8 vallen,
base64 value. Path construction of `\pen` itself was not traced [I].
