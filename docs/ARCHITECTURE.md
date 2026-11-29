# Architecture

## Layering (and why)

The package mirrors the layering of the original client, because each
layer has exactly one reason to change:

```
socket bytes
   |  receiver.py        HTTP tunnel framing (the OdigoNet.dll layer)
   v
one message buffer
   |  header.py          11-byte header + validation (CNwMessage layer)
   |  receiver.py        zlib flag + fragment reassembly (OdigoNetProt)
   v
opcode + payload
   |  registry.py        type-byte / opcode / kind-byte dispatch
   v
message object
   |  messages/*.py      one class per CNw* class, fields in Encode order
   |  buffer_reader.py   the wire primitives (CBufferReader mirror)
   |  details.py         embedded structs (demographics, partner, ...)
```

* **buffer_reader** owns every primitive and every bounds check. Nothing
  else touches raw bytes. (Mirrors CBufferReader; the original throws
  CNwMessageDecodingException on underrun, we raise MessageDecodingError.)
* **header** owns the 11-byte fixed part, the compression flag, and the
  seq/total_seq validation - the two things CNwMessage::Decode enforces.
* **messages/** owns request construction. One module per family
  (base, session, friends, queries, instant) so a protocol fix touches
  one file. Classes inherit exactly like the C++ hierarchy, and each
  `_decode_body` calls `super()` first - the same base-first order the
  original Encode chain writes in.
* **details** owns the embedded structs shared across families
  (CChatPartnerDetails appears in instant messages; CDemographicDetails
  in registration; helper lists in ads/plugins/sync).
* **registry** is the only place that knows the opcode table and the
  three dispatch rules (type byte -> ACK/NACK; opcode 41 -> kind byte;
  opcode table -> class). Receive-only: no response classes.
* **receiver** is the only place that knows sockets. It composes
  framing + decompression + reassembly + dispatch and calls user code
  back with finished message objects. It never writes to the socket:
  the task is receive-only by definition.

## Design decisions

1. **Encode order as the receiving spec.** The client's Decode functions
   carry version skew (they read older/shorter layouts than Encode
   writes). For client->server traffic the client's Encode is ground
   truth, so every field list here was extracted from the Encode
   functions, and the skews are documented in PROTOCOL.md.
2. **Unknown bytes are kept, never dropped.** Every message keeps
   `trailing_raw`; unknown opcodes decode to CNwUnknownMessage with the
   whole body raw; the registration RSA tail stays raw; unknown instant
   kinds fall back to the base class with raw private data.
3. **Verified vs inferred is written in the code.** `[V <addr>]` on a
   field means the wire order and type were seen in the disassembly at
   that address; `[I]` means inferred. This keeps the honesty of the
   reverse engineering visible at the exact point of use.
4. **Tolerant tails where the protocol is version-gated.**
   CChatPartnerDetails / CDemographicDetails / instant-message tails
   append fields by client version. They are length-prefixed where the
   protocol provides a length (partner details), and otherwise read in
   wire order while bytes remain, with rollback at the one ambiguous
   boundary (registration's un-prefixed RSA tail).
5. **No external dependencies.** Everything runs on the standard
   library (socket, socketserver, zlib, unittest), so the package drops
   into any Python 3.10+ environment.

## Testing strategy

`tests/helpers.py` is an *independent encoder* written from the wire
spec, so decoders are tested against the spec rather than against
themselves. Three levels:

* unit: every primitive (endianness, boolean==1 rule, string prefixes,
  colorref transform, bounds errors);
* unit: message construction per family (login, keepalive, get-user,
  friend list, ACK/NACK via type byte, instant incl. kind dispatch and
  font tail, registration demographics + RSA tail boundary);
* integration: real sockets - plain POST, zlib-compressed POST,
  multiple POSTs on one persistent connection, fragment reassembly, and
  a full OdigoServer end-to-end login receive.

## Entry points (added)

* `cli.py`: `python -m odigo_server`, listens on both client ports and prints
  decoded messages plus connection logs.
* `clientconfig.py`: reads/patches the client's `Config\pen` so the client
  connects to the local server; keeps a `pen.bak`.
* `receiver.py` auto-detects persistent-TCP versus HTTP framing per
  connection and logs through the `odigo_server` logger. Failures that used
  to vanish in a thread now reach `on_error` and the log.
