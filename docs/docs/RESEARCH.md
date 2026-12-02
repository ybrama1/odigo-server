# Bringing Odigo 3.0 back online: how the protocol was reverse-engineered

Odigo was an Israeli instant messenger, popular around 2000-2004. Its
servers were shut down long ago, the protocol was never documented, and
the client refuses to do anything without a server to talk to. This file
is the story of how the protocol was recovered from the one thing that
survived: the client itself.

## Starting point

No source code, no specification, no server. The only artifact is the
last client installer, `odigo3b_537eng.exe` (build 537), preserved by the
Internet Archive's Wayback Machine capture of odigo.com from June 2004.

The installer is a Wise self-extracting archive. REWise (an open-source
Wise extractor, built from source) unpacks it into the program directory;
the interesting part is `Bin/`:

| module | role in the protocol |
| --- | --- |
| OdigoNet.dll | sockets: persistent TCP and the HTTP tunnel |
| OdigoZ.dll | zlib 1.1.3, statically linked |
| OdigoNetProt.dll | decoder dispatch, compression flag, reassembly |
| OdigoMsg.dll | the message classes, every Encode/Decode exported |
| OdigoSec.dll | RSA, used for the key exchange only |
| OdigoEngineDll.dll | engine dispatch on the response side |

## Method

Three techniques, each covering what the others cannot.

**Static analysis.** The DLLs are ordinary PE files (image base
0x10000000), so `objdump -d -M intel` disassembles them directly. The
message classes in OdigoMsg.dll all derive from CNwMessage and override
Encode/Decode, so the wire layout of every message is spelled out as a
chain of WriteShort/WriteLong/WriteBytes calls. Following those chains
gave the field-by-field layout of every request, the 11-byte header
written by CNwMessage::Encode, and the fragment limit (0x14) enforced in
the header decode. Calls through the import table were resolved with a
small PE import parser, so imported reader/writer calls show their real
names instead of addresses. The exact instructions for the key functions
are in [CLIENT_FUNCTIONS.md](CLIENT_FUNCTIONS.md).

**Traffic analysis.** Once a first stub server answered anything, the
client started talking, and every captured byte could be matched back to
the disassembly. The capture is what pinned down the things static
reading alone left ambiguous: exact header bytes on the wire, the auth
block the client inserts after the opcode once it holds the server key,
and the real response codes the engine accepts.

**Iteration.** Implement a piece, point the unmodified client at it,
watch what it sends next, fix, repeat. Every stage was confirmed against
the real client, never against a simulation of it.

## What was hard

**The login hash.** Login does not send the password; it sends an MD5.
The construction is MD5 over a 19-byte prefix plus the password XORed
with 0x52 and the inverted first four bytes of our own key blob. Getting
this wrong by one byte means a silent rejection; the final proof was
reproducing, bit for bit, the hash from a real captured login.

**The compression flag.** Some messages arrived zlib-compressed and some
did not, with no length field to explain it. The flag turned out to be
bit 7 of the first header byte, the high bit of the u16 opcode, which is
why opcodes above 255 in the header are not opcodes at all. The client
compresses only when the encoded body passes 300 bytes
(CPostingAgent::PostToTarget).

**The resend contract.** The client's outbox resends a request roughly
every 10 seconds until a message with the response opcode (request +
128) arrives. A server that answers with the wrong opcode, or answers
correctly but too late, watches the client retry forever. SendOffline is
the exception that cost a session: its ACK must use opcode 161.

**User ids can never repeat.** The client keeps every account it ever
registered. If a recycled id appears, the client confuses the new account
with the old one. The server starts new user ids from the current time
so this cannot happen.

**Server selection.** The client resolves `Network.OdigoRTServer`
(fet.odigo.com, long dead) from `<Odigo>\Config\pen`, a small base64
key-value file. Redirecting the client means rewriting that file, which
`python -m odigo_server.clientconfig` does.

## Design considerations, edge cases and open questions

Separate from the problems above (all of which were hit and solved),
these are the questions a server for this protocol has to take a
position on. The positions taken here, and what is still open:

* **Malformed input.** Every reader is bounds-checked and every failure
  is one clean exception type, so garbage disconnects one connection and
  nothing else. The fuzz suite (tests/test_fuzz.py) drives random
  buffers, every truncation and single-bit flips of a valid login, bad
  zlib streams, decompression bombs, oversized frames and fragment
  floods through the same pipeline the socket code runs, and requires a
  controlled rejection or a correct decode, never a crash.
* **Concurrency.** One thread per connection; presence pushes write to
  other connections' sockets, so each connection owns a write lock. The
  SQLite store is the single arbiter of user state, which sidesteps
  in-memory race conditions entirely. A failing handler is logged and
  must never drop its connection, because the client treats a dropped
  connection as a reason to resend everything.
* **Versioning.** The protocol has no negotiation; the header type byte
  0x43 is the only version marker, and later client builds grew tails on
  existing messages (the demographics version tails under opcode 15).
  The server therefore keeps unknown fields under their offset names,
  preserves bytes it does not understand instead of dropping them, and
  never invents an answer.
* **Security posture.** The 2001 design authenticates with an MD5 hash
  that is itself a login credential, and traffic after the key exchange
  is plaintext. The faithful choice is to reproduce that and scope the
  server to private networks, which is stated plainly in the README,
  rather than to half-fix a protocol the client cannot change.
* **Open questions.** The constant-based challenge type 1 key exchange;
  the purpose of the post-handshake auth block (base64 token, machine
  id, counter); frame type 0x48 in the persistent reader; the exact
  semantics of the graph-query counters; the conference-server protocol
  behind PositionUpdate.

## What came out of it

* The complete request set: about 35 opcodes, their names, fields and
  wire order ([PROTOCOL.md](PROTOCOL.md) and `odigo_server/messages.py`).
* The response rule (request + 128), ACK/NACK by the header type byte,
  both transports, the fragmentation and compression rules.
* A working server: the unmodified client registers, logs in, finds
  users, manages friends and exchanges messages against it.
* A test suite that encodes the spec independently and replays captured
  client traffic, plus fuzzing of the parser against malformed input.

Everything the client still sends that is not answered is listed openly
in the README under Known limits.
