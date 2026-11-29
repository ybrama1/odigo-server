# Odigo 3.0 Wire Protocol (server-receiving side)

Reverse-engineered from the original 2001 client binaries:

| Module | Role |
| --- | --- |
| OdigoNet.dll | sockets, persistent TCP, HTTP tunnel (CTcpNetConnection) |
| OdigoZ.dll | zlib 1.1.3 (statically linked) |
| OdigoNetProt.dll | decoder dispatch, compression flag, fragment reassembly |
| OdigoMsg.dll | message classes (every Encode/Decode exported) |
| OdigoSec.dll | RSA (registration key material only) |
| OdigoEngineDll.dll | engine dispatch (response = request + 128) |

Marks: **[V]** = verified in the disassembly (address given). **[I]** =
inferred (documented, no direct binary proof).

## 1. Transport [V]

OdigoNet is TCP only (no sendto/recvfrom; "CUdpManager" is a misnomer).
The user's connection preference picks one of two framings
(`CTcpNetConnection::SetNetworkParams` 0x100042e0); the server detects it
from the first byte.

* **Persistent TCP**, port `Network.OdigoPort` (2562). Frame built by
  `SendData` 0x100046c0, read by `PersistentListener` 0x10004a80:
  `0x4F | u16 1 | u16 length | message` from the client (the server's frames are
  described under responses). A frame type `0x48` ('H') exists in
  the reader; its meaning is not established. Limit: `1 + length + 6 < 0x2000`.
* **HTTP tunnel**, port `Network.OdigoTcpPort` (80). Each message is the
  body of an HTTP/1.0 POST on a long-lived connection (`SendHttpData`
  0x10004750, `ExtractMessage` 0x10005280): request line
  `POST http://<host>:<port> HTTP/1.0`, headers (Accept, User-Agent,
  Proxy-Connection, Content-type), `Content-length: <n>`, empty line, body.
  Line endings are mixed (\r\n, then \n).

## 1b. Server selection [V]

`CTcpNetConnection::Create` 0x10003ec0 resolves `Network.OdigoRTServer`
(inet_addr, then gethostbyname); if that fails it uses
`Network.OdigoRTServerIp` and stores it back. Both come from
`<Odigo>\Config\pen` (u16 LE count, then u8 length + base64 for each key
and value). Shipped: `fet.odigo.com` / `216.33.42.72`, both dead, so the
client must be redirected: `python -m odigo_server.clientconfig`.
The code that builds the `\pen` path was not traced [I].

## 2. Message header (11 bytes, big-endian) [V]

CNwMessage::Encode 0x1002b5f0 / Decode 0x1002b760:

| offset | size | field |
| --- | --- | --- |
| 0 | 2 | opcode u16. Bit 7 of byte 0 = compression flag (below); opcode = low byte, e.g. 169 InstantResponse |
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

## 6. Messages

The layout of every request (opcode, name, fields in wire order, address of
the client's Encode) is data in `odigo_server/messages.py`; that file is the
single source of truth and is not repeated here. Response opcodes are the
request opcode + 128 (OdigoEngineDll 0x1001177f); ACK/NACK use opcodes 1 and
2 with header type byte 2 and 3.

## 7. Known gaps (honest list)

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

* AuthRequest (36) [V]: the client sends it before Registration (challenge
  type 2) and holds the registration until the answer arrives. AuthResponse
  (164) is `challenge_type:u8 key:blob16`, handled at 0x1003a610 in the
  engine: the reply must have `response_to_id` equal to the request and a
  key length above 0, and the key must load as an RSA public key, or the
  client never sends Registration (it retries the AuthRequest every 10 s;
  this is what the first real-client log showed). Key = 258 bytes
  `bits:u16 | exponent:128 | modulus:128`, big-endian [V CPublicKey::
  SerializeFromArray 0x10005e00, NN_Encode 0x10004800]. The client then
  encrypts `'R' + string` with PKCS#1 v1.5 type 2 [V 0x1003ab40,
  EncryptPublicImpl 0x10004310] and puts the result in the Registration
  tail. What the string is (probably the password) is [I]. Challenge type 1
  (Login without the preference flag) uses a different, constant-based
  path [V 0x1003acb0] that is not handled yet.
* After the key exchange the client puts a block between the opcode and the
  type byte of the header: `str8 base64 token | 16 bytes machine id |
  u64 counter` (49 bytes; real capture of Registration). `strip_auth_block`
  removes it. Its purpose is [I]; which messages carry it is unknown (seen
  on Registration only). Registration's `password` field is then
  `01 80 | 128-byte RSA block` (the block holds `'R' + secret`); the server
  decrypts it. At login the client sends a hash of the secret (see "Login
  password" below), so the server stores that hash and never the secret.
* Registration (7): the RSA tail has no length prefix, so it is kept raw
  right after the fixed demographics prefix. The demographics version tails
  are decoded for opcode 15 only.

## Server -> client responses (`responses.py`)

A response to request opcode N has opcode N + 128, header type 0x43, seq
and total_seq 1, then `response_to_id u32` (the request's msg_id) and the
fields below. Verified from the client's Decode functions.

* LoginResponse (133) [V OdigoMsg 0x10012870]: status u8 (1 = ok; the decoder keeps the
  byte as ReplyStatus and sets "login successful" only when it is 1; what the UI shows
  for other values is [I]; 2 opens the "already logged in" dialog [V Odigo.exe 0x4329d5]), server_time
  u64, six u32 server IPs (zero = ignored), update_required, update_forced,
  latest_version u16, download_url (u16 length + bytes), im_mask u8,
  is_representative, rep_description (u8 length + bytes), registration_id u64,
  irc_ip u32, irc_port u16.
* Login password [V engine 0x1003acb0, reproduced against the real log]: the client
  sends `01 10` + MD5(P + xor52(password + ~key[:4])) where P is the 19-byte prefix
  built from the format "%c%c%c%c%c%c%cr v%c%c%c%c%c%c%c%c", key[:4] the first 4
  bytes of the key blob from AuthResponse (`04 00 00 00` for ours), and xor52 XORs
  each byte with 0x52. The password is the registration secret minus its leading "R"
  (the hash of a real account matched with exactly that). The u16 that follows `behind_firewall`
  in Login is the client's TCP P2P port (33384, then 34331 in two sessions; Reconnect sent the
  same number as tcp_p2p_port), not a user status: SetUserStatus takes a u8, SetTCPP2PPort a u16.
* RegistrationResponse (135) [V Decode 0x1000f540, Encode 0x1000f3e0, getters]:
  registration_id u64, user_id u64, status u8 (1 = ok).
* GraphQueryResponse (138 for opcode 10, 146 for opcode 18) [V Decode 0x10006570,
  codes from the OdigoMsg data exports]: encryption u8 (must be 0), u16, population
  segment u8, item count u8, items. We send zero items.
* SpecialSearch `start_from_record` is 1 for the first page in the real log, so it is
  treated as 1-based [I].
* KeepAliveResponse (155) [V 0x100036b0]: first_offline u32, last_offline u32.

Framing. Persistent TCP: `4F | u16 extra | u16 length | extra bytes | message`;
the client discards the extra bytes [V PersistentListener 0x10004a80], so we
send 0. (The client's own frames carry the constant 1 there with no extra
bytes [V SendData 0x100046c0], so the receive side is unchanged.) HTTP tunnel:
`HTTP/1.0 200 OK`, a `Content-length`, a blank line, the message [V 0x10005280].
* FriendNotification record [V Encode 0x10014a60, Decode 0x10014b80]: length u8
  (22, the rest of the record; the client skips what it does not know),
  user_id u64, connection_status u8, ip u32, udp_port u16, tcp_port u16,
  client_version u16, connection_details u8, user_status u8, published_devices u8.
  Which connection_status value means "online" is not established; we send 1 [I].
* CheckBuddiesResponse (150) [V Decode 0x10009270]: u16, sequence u8, u16 count,
  notifications. Opcode 177 (server push) uses the same class layout.
* FriendsNotification (157) [V Decode 0x1000afc0]: u32, u8 count, then per user
  user_id u64, status u8, ip u32, port u16, bool, bool.
* CrudFriendResponse (173) [V Encode 0x1000a4b0]: u16, one notification.
* CrudFriend actions [V constants]: create 0, delete 1, update 2.

* GetOfflineResponse (160) [V Decode 0x100080a0]: u32 sequence, u32 sending
  time, u16 length + message bytes, optional u8 (forwarded device, not sent).
* KeepAlive request fields [V getters]: f_70 offline-message sequence, f_74 ads
  sequence, f_78 buddies sequence. The reply's first/last offline sequence
  tell the client which stored messages to fetch with GetOffline (32).

Messaging. Instant messages (41, every kind) are relayed unchanged to the
target if online and the sender gets an ACK; SendOffline (33) stores the blob
and is ACKed with opcode 161 (33 + 128, the opcode the client's outbox waits for
[V COutbox 0x10004110/0x100042e0]; with opcode 33 the client resent it every 10 s
[V real log]). The recipient finds it through KeepAlive, which the client sends
about 120 s after it connects [V real logs], and fetches it with GetOffline
(one request per sequence from first to last [V OdigoEngineDll 0x1000d100-0x1000d1c0]).
That instant-message ACKs (41) should also carry 169 is [I], not changed.

* GetUserResponse (153) [V CChatPartnerDetails::Decode 0x10019070]: the profile
  record (user_id, ip, port, nickname, url, picture, age, gender, languages,
  ..., note, interests, show_id, online, version, behind_firewall) followed by
  optional version tails, which we omit. An empty body means "no such user"
  [V 0x1000f1c0]. Nickname is the registration first name [I].
* GetUserNetDetailsResponse (159) [V Decode 0x1000eb50]: ip u32, port u16,
  online, behind_firewall, using_tcp, a flag, status u8, tcp_p2p_port u16,
  version u16, devices u8. The request has no target field, so we answer for
  its user_id [I], with no address.
* ChatPartnersQueryResponse (139) [V Decode 0x10004d40]: u16, u16, encryption u8
  (0 = none), u16, then (only if encryption is 0) u8 count and that many
  Partner records (layout in Stage 5b below).
* SpecialSearchResponse (163) [V Decode 0x10010f30, CSearchDetails::Decode
  0x10021bd0]: has_more bool, encryption u8 (0), u16 count, then per user:
  u16, user_id u64, hide_id bool, nickname, first name, last name, email (u16-length
  strings), age_range u8, gender u8, geo u64. The request's strings are first
  name, last name, nickname, email in that order [V getters 0x70/0x74/0x78/0x7c];
  the client's "search by name" sends the nickname. We treat the nickname as the
  registration first name [I].
* ChatModeUpdate (12) has no response class in the client [V]: no answer.
* GetOffline with nothing stored: we send an empty message [I].
* Picture requests arrive as plain HTTP GET (`/odigo/image...`) on port 80; we answer 404 [I].

ACK from the server [V Decode 0x1002ab00]: response_to_id u32, then one u32.
Not yet implemented: the other responses; their layouts get checked against
the response class Encode before use. Login failure code 2 and the
server_time unit (seconds) are guesses [I].

## Stage 5b responses

* Partner record in ChatPartnersQueryResponse [V CChatPartnerDetails::DecodeCPDM 0x10019890]: u16 size (counts itself), user_id u64, pict_ind u16, ip u32, port u16, brand_id u16, odigo_version u16, match_score u8, mood u8, intentions u8, note (u16 length + bytes), nickname (u8 length + bytes), gender u8, web_flags u8 (bit 1 = on the web), user_status u8, tcp_p2p_port u16, devices u8. Which users the server returns is [I].
* ReconnectResponse (165): plain ack, response_to_id u32 + u32 0 [V].
* PluginsVerificationResponse (193) and GetNewFriendsDetailsResponse (176): u16, u16 count, records; we send count 0 [V layout, I content].
* GetBrandAdsParamsResponse (162) [V Decode 0x10002db0]: sent all empty/zero [I].
* Not answered (complex, never seen in a log): UserDetailsSync, PositionUpdate, CheckPresence, SynchronizeFriendList, StatisticsGraph, RealtimeGraph.

## The bot (user 99999, "Odigo Bot")

A normal row in the users table (made at start-up), so search, GetUser and ChatPartnersQuery find it. It is always online, nobody can log in as it, and an instant message sent to it is ACKed. A plain text message (kind 1) gets one text message back from the bot, built from the same layout the client decodes (`responses.TEXT_MESSAGE`) with an empty font and the bot's id and nickname as sender [I: the client accepts it; not tried with the real client]. The reply text comes from `bot.answer()`.

## Instant-message head, as seen in a real log

First body byte = message type (1 Instant, 2 Url, 3 ChatRequest, 4 AddFriendRequest
[V constructors], so "hello" typed into the Add Friend dialog arrives as type 4), then
encryption_kind u16, origin_ip u32, origin_port u32 (the client's P2P port), origin_message_id u32
(equals the header msg_id), origin_user_id u64 (the sender), target_user_id u64 [V getter names,
real values match]. The partner block in the real message is 42 bytes while its length prefix
says 47, so the decoder keeps everything read up to that point (`undecoded_tail`) [V log, I cause].
The server ACKs an add-friend request to the bot; what reply the client expects is unknown [I].
