# Reverse-engineering the Odigo 3.0 protocol

Odigo was an instant messenger popular around 2000-2004. Its servers
were shut down long ago and the protocol was never documented, so the
only surviving specification of it is the client itself. This document
describes the research process that recovered the protocol, as ordered
stages. Each stage notes the problems typical of that stage and how they
are approached; the concrete results are the ones that occurred in this
project.

## Stage 1: Obtaining and unpacking the client

The vendor is gone, so the starting point is an archived installer:
`odigo3b_537eng.exe` (build 537), preserved by the Internet Archive's
Wayback Machine capture of odigo.com from June 2004. The installer is a
Wise self-extracting archive; REWise, an open-source Wise extractor
built from source, unpacks it into the program directory. The protocol
lives in `Bin/`:

| module | role in the protocol |
| --- | --- |
| OdigoNet.dll | sockets: persistent TCP and the HTTP tunnel |
| OdigoZ.dll | zlib 1.1.3, statically linked |
| OdigoNetProt.dll | decoder dispatch, compression flag, reassembly |
| OdigoMsg.dll | the message classes, every Encode/Decode exported |
| OdigoSec.dll | RSA, used for the key exchange only |
| OdigoEngineDll.dll | engine dispatch on the response side |

Typical problems at this stage: vendor sites and download mirrors rot,
so captures have to be verified against each other (size, timestamps,
internal version stamps), and old installer formats have no official
extractors, so the unpacking tool itself has to be built and trusted
first.

## Stage 2: Static analysis of the binaries

The DLLs are ordinary PE files (image base 0x10000000), so
`objdump -d -M intel` disassembles them directly. Every message class in
OdigoMsg.dll derives from CNwMessage and overrides Encode/Decode, so the
wire layout of every message is spelled out as a chain of
WriteShort/WriteLong/WriteBytes calls. Following those chains yields the
field-by-field layout of every request, the 11-byte header written by
CNwMessage::Encode, and the fragment limit (0x14) enforced in the header
decode. The exact instructions of the key functions are quoted in
[CLIENT_FUNCTIONS.md](CLIENT_FUNCTIONS.md).

Typical problems at this stage, all present here:

* **Indirect calls.** C++ virtual dispatch hides call targets behind
  vtables, and the linker folds identical functions, so the same address
  answers to two names (ReadInt and ReadLong). Import-table calls have
  to be resolved with a small PE import parser before the disassembly
  reads as names instead of addresses.
* **Unknown fields.** Not every field's meaning is recoverable from the
  code that writes it. The working convention: name a field by its
  object offset (`f_70`) until a capture proves its meaning, and never
  invent a name.
* **Constants that matter hide in arithmetic.** The compression flag is
  bit 7 of the first header byte, the high bit of the u16 opcode, which
  is why values above 255 in the opcode word are not opcodes at all.

## Stage 3: Traffic analysis

Once a stub server answers anything, the client starts talking, and
every captured byte can be matched back to the disassembly. Captures pin
down what static reading leaves ambiguous: exact header bytes on the
wire, the auth block the client inserts after the opcode once it holds
the server key (`str8 token | 16 bytes machine id | u64 counter`), and
the response codes the engine actually accepts.

Typical problems at this stage:

* **The client only talks when it is happy.** AuthResponse (164) must
  carry `response_to_id` equal to the request and an RSA key that loads,
  or the client never sends Registration; it retries the AuthRequest
  every 10 seconds instead. A capture of a failing exchange shows
  repetition, not errors.
* **Compressed and plain traffic mix freely.** The client compresses
  only when the encoded body passes 300 bytes
  (CPostingAgent::PostToTarget), so captures alternate between zlib
  streams and plain bytes under the same framing.

## Stage 4: Iterative implementation

Implement a piece, point the unmodified client at it, watch what it
sends next, fix, repeat. Every stage is confirmed against the real
client, never against a simulation of it. The problems this stage
actually produced:

* **The login hash.** Login sends an MD5, not the password: a 19-byte
  prefix plus the password XORed with 0x52 and the inverted first four
  bytes of the client's own key blob. One byte wrong is a silent
  rejection; the proof of correctness is reproducing, bit for bit, the
  hash from a real captured login.
* **The resend contract.** The outbox resends a request roughly every
  10 seconds until a message with the response opcode (request + 128)
  arrives, so a wrong or late answer looks like endless retries.
  SendOffline is the exception that costs a session: its ACK must use
  opcode 161.
* **User ids can never repeat.** The client keeps every account it ever
  registered and confuses a recycled id with the old one, so the server
  starts new ids from the current time.
* **Server selection.** The client resolves `Network.OdigoRTServer`
  (fet.odigo.com, long dead) from `<Odigo>\Config\pen`, a small base64
  key-value file. Redirecting the client means rewriting that file;
  `python -m odigo_server.clientconfig` does it.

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
