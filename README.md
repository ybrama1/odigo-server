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
  receiver.py        persistent-TCP + HTTP tunnel framing, zlib, reassembly, socket server
  cli.py             `python -m odigo_server` entry point
  clientconfig.py    read/patch the client's Config\pen (server address)
tests/               59 unit + integration tests (stdlib unittest)
docs/PROTOCOL.md     the full wire spec with binary evidence addresses
docs/ARCHITECTURE.md module map and the reasoning behind it
examples/run_server.py
```

Every field in the decoders is marked `[V]` (verified against the
disassembly, address given) or `[I]` (inferred). Unknown bytes are kept
as raw fields, never dropped.

## Usage

Run the receiver (prints every decoded request and logs every connection):

```
python -m odigo_server              # listens on 2562 (persistent TCP) and 80 (HTTP tunnel)
python -m odigo_server --port 2562  # one port only (no admin rights needed)
python -m odigo_server -v           # also log every raw frame as hex
```

As a library:

```python
from odigo_server import OdigoServer

def on_message(msg, conn):
    print(msg)

server = OdigoServer(("0.0.0.0", 2562), on_message)
server.serve_forever()
```

## Pointing the real Odigo client at your server

The client never connects to your machine on its own. It reads its server
from `<Odigo>\Config\pen` (default `C:\Program Files (x86)\Odigo\Config\pen`):

| key | shipped value | meaning |
| --- | --- | --- |
| `Network.OdigoRTServer` | `fet.odigo.com` | host name, tried first (no longer resolves) |
| `Network.OdigoRTServerIp` | `216.33.42.72` | fallback IP, used when the name does not resolve (dead) |
| `Network.OdigoPort` | `2562` | persistent TCP port (direct connection) |
| `Network.OdigoTcpPort` | `80` | HTTP tunnel port (proxy/firewall mode) |

So an unmodified client connects to `216.33.42.72:2562` and your server sees
nothing. Redirect it:

```
python -m odigo_server.clientconfig "C:\Program Files (x86)\Odigo\Config\pen" show
python -m odigo_server.clientconfig "C:\Program Files (x86)\Odigo\Config\pen" redirect 127.0.0.1
```

This writes `pen.bak` first and rewrites the four host keys. Close Odigo
completely (check Task Manager for `Odigo.exe` and `NetD.exe`), run the
command, start the server, then start Odigo. `restore` puts the original
back. Alternative without editing files: add `127.0.0.1 fet.odigo.com` to
`C:\Windows\System32\drivers\etc\hosts` (as administrator).

When the client starts you should see `connected`, `transport: persistent
TCP framing` (or `HTTP tunnel`) and one `message opcode=...` line per
request. If you see nothing at all, see the checklist in
docs/TROUBLESHOOTING.md.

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

59 tests: primitive unit tests, per-family message construction tests,
socket-level integration tests (HTTP tunnel and persistent TCP framing,
transport auto-detection, compression, fragmentation, end-to-end receive)
and config-file tests.

## Requirements

Python 3.10+, standard library only.
