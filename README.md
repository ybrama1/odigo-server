# odigo_server

A receive-only Python implementation of the Odigo 3.0 (2001) server-side
protocol, reverse-engineered from the original client binaries
(OdigoMsg.dll, OdigoNetProt.dll, OdigoNet.dll, OdigoZ.dll).

It accepts client connections over the Odigo HTTP tunnel, handles zlib
compression and multi-fragment messages, and builds a typed request
object for every incoming message - one class per original CNw* message
class, with the matching fields per message type and the original
inheritance chain. It never sends replies.

## Layout

```
odigo_server/
  exceptions.py      error hierarchy (mirrors CNwMessageDecodingException)
  buffer_reader.py   wire primitives, big-endian, bounds-checked
  header.py          the 11-byte message header + validation
  opcodes.py         INwMessageCodes constants (request direction)
  details.py         embedded structs (demographics, partner details, ...)
  messages/
    base.py          CNwMessage + request/response base chain, ACK/NACK
    session.py       Login, Registration, Reconnect, KeepAlive, ...
    friends.py       buddy / friend-list management
    queries.py       presence, search, offline, notes, ads, plugins
    instant.py       opcode-41 family, kind-byte dispatch (11 classes)
  registry.py        type-byte / opcode / kind-byte dispatch
  receiver.py        HTTP tunnel framing, zlib, reassembly, socket server
tests/               39 unit + integration tests (stdlib unittest)
docs/PROTOCOL.md     the full wire spec with binary evidence addresses
docs/ARCHITECTURE.md module map and the reasoning behind it
examples/run_server.py
```

Every field in the decoders is marked `[V]` (verified against the
disassembly, address given) or `[I]` (inferred). Unknown bytes are kept
as raw fields, never dropped.

## Usage

```python
from odigo_server import OdigoServer

def on_message(msg, conn):
    print(msg)

server = OdigoServer(("0.0.0.0", 5190), on_message)
server.serve_forever()
```

Decoding a single captured buffer without sockets:

```python
from odigo_server import decode_wire_message
msg = decode_wire_message(buffer_bytes)   # handles header + zlib flag
```

## Tests

```
cd odigo_server   # the directory that contains this README's parent package
python3 -m unittest discover -s tests -v
```

39 tests: primitive unit tests, per-family message construction tests,
and socket-level integration tests (plain POST, compressed POST,
persistent connection, fragmentation, end-to-end server receive).

## Requirements

Python 3.10+, standard library only.
