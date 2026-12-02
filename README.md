# odigo-server

[![tests](https://github.com/ybrama1/odigo-server/actions/workflows/tests.yml/badge.svg)](https://github.com/ybrama1/odigo-server/actions/workflows/tests.yml)

A Python server for the Odigo 3.0 instant-messaging protocol (2001),
reverse-engineered from the original client binaries. It lets the
unmodified Odigo client register, log in, find users and exchange messages
again, long after the official servers went offline. Pure standard library,
Python 3.10+.

## Why it exists

The Odigo servers are gone and the client refuses to run without one. This
project documents the wire protocol from the client's own code and
implements the server side of it, so the client works again. Unknown fields
keep their object offset as name (`f_70`) instead of an invented one.

## Status

What works with the client today:

* RSA key handshake (AuthRequest), registration and login, including the
  client's MD5 login hash
* User search, chat-partner list and user-details queries
* Instant messages to the built-in bot: delivered, ACKed, and the bot's
  text reply accepted
* Offline messages: SendOffline stored and ACKed with the opcode the
  client's outbox waits for (161), then announced by KeepAlive and fetched
  with GetOffline

Implemented and covered by tests, but exercised only by our own byte-level
client so far: presence and friend-list pushes, client-to-client relay, the
HTTP tunnel transport.

Open issue: the client process quits a few seconds after some server
responses (the graph polling and the bot's reply). Under investigation;
every exchange up to that point completes.

## Quick start

```
python -m odigo_server          # ports 2562 (persistent TCP) and 80 (HTTP tunnel)
python -m odigo_server -v       # also log raw bytes
python -m odigo_server --db my.db
```

You need the original Odigo 3.0 client. It is not hosted here; the
vendor's own installer is preserved by the Internet Archive:
[odigo3b_537eng.exe from odigo.com (archived copy)](https://web.archive.org/web/20040603134827/http://www.odigo.com:80/30/odigo3b_537eng.exe).

Then point the client at it. The client reads its server from
`<Odigo>\Config\pen`, shipped as `fet.odigo.com` / `216.33.42.72` (both
dead), so close Odigo and run:

```
python -m odigo_server.clientconfig "C:\Program Files (x86)\Odigo\Config\pen" redirect 127.0.0.1
```

(writes `pen.bak`; `restore` undoes it; `show` prints the keys). Or add
`127.0.0.1 fet.odigo.com` to the hosts file. Start the server, then Odigo.
Nothing printed? See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

As a library:

```python
from odigo_server import OdigoServer
from odigo_server.handlers import Handlers
from odigo_server.store import Store

handlers = Handlers(Store("odigo.db"))   # or any function (message, conn) -> None
server = OdigoServer(("0.0.0.0", 2562), handlers)
server.serve_forever()
```

## Demo

A scripted client session against the server: register, log in, send a
text message to the built-in bot, get its reply. Then the test suite.
The script is [examples/demo_session.py](examples/demo_session.py).

![Demo session against the server](docs/odigo_demo.svg)

## The bot

User 99999, "Odigo Bot", is created at start-up. It is always online,
visible in search, friend list and chat partners like any user, and answers
every plain text message. Edit `answer(text)` in `odigo_server/bot.py` to
change its reply; nothing else needs to change.

## Architecture

One file per step of the byte path: accept (`server.py`), frame
(`transport.py`), header (`header.py`), decode (`decode.py` driven by
`messages.py` and `schema.py`), act (`handlers.py` over a SQLite
`store.py`), encode (`responses.py`).

The key choice: messages are data, not classes. The original C++ has about
60 message classes; porting them one class per message would be ~1,500
lines of near-identical field reads for what is, on the wire, a flat list
of fields. Here each layout is one string (`"user_id:u64 name:str8"`) with
and a 70-line
schema module reads and writes any of them. Adding or fixing a
message is a one-line edit.

Every message the client can send, by opcode:

![Protocol opcodes grouped by purpose](docs/odigo_opcodes.svg)

The byte layout each message class writes on the wire:

![Wire byte layout per message class](docs/odigo_buffer_layout.svg)

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the choices.
[docs/PROTOCOL.md](docs/PROTOCOL.md) is the wire spec. The server
responses by opcode, with what the client does with each:

![Server responses by opcode and their wire fields](docs/odigo_server_responses.svg)

## Tests

```
python -m unittest discover -s tests
```

98 tests. A second, independent encoder (`tests/wire.py`) is written from
the spec, so decoding is checked against the spec and not against itself.
Fixtures include messages captured from the client, and whole
conversations (register, log in, friends, messages, the bot) run over
sockets. `tests/test_fuzz.py` throws malformed input at the parser:
random buffers, every truncation and single-bit flips of a valid login,
bad zlib streams, decompression bombs, oversized frames, fragment floods.
Garbage must come back as a clean decode error, never a crash, and the
next good message must still work.

## Known limits

* Built for a private network. Requests carry a user id the server
  believes without checking it against the connection, and traffic after
  the key exchange is unencrypted, as in the original protocol.
* The server stores the MD5 login hash the client sends; that hash alone
  logs in (that is how the 2001 protocol works).
* Not answered yet: UserDetailsSync, PositionUpdate, CheckPresence,
  SynchronizeFriendList and the graph queries. An unanswered request is
  logged, never answered wrongly.

## Future work

* Answer the requests listed above; the wire layouts are decoded already,
  what is missing is the behavior the client expects behind them.
* Challenge type 1 of the key exchange (login without the preference
  flag), a constant-based path the engine also accepts.
* The chat-room protocol: the client expects a separate conference
  server, and PositionUpdate is how it finds one.
* Picture hosting: the client fetches avatars over plain HTTP GET; the
  server answers 404 today.

## Provenance and ethics

Everything in this repository is my own work. No vendor source code,
leaked material or proprietary files are included, and the original
client is not hosted or distributed here; the write-ups only describe
what it does. The protocol was recovered independently, from the client
binaries and observed traffic, for interoperability and as a learning
exercise in reverse engineering. The client is a 2001 artifact that no
longer connects to any service; this project gives it a server to talk
to again, nothing more.

## Layout

```
odigo_server/
  server.py      accept clients, detect transport, call the handlers
  handlers.py    what the server does with each request (one method each)
  store.py       SQLite users
  auth.py        the login password hash the client sends
  bot.py         the built-in bot user; answer() is its reply
  responses.py   server -> client layouts and message builders
  transport.py   persistent-TCP and HTTP framing, fragments, zlib
  header.py      the 11-byte header
  decode.py      header + body -> Message
  keys.py        the server RSA key sent in the AuthRequest reply
  schema.py      the field language: reads and writes it
  messages.py    every request, one line each
  reader.py      wire primitives
  clientconfig.py  patch Config\pen
  cli.py         python -m odigo_server
docs/            ARCHITECTURE.md (why), PROTOCOL.md (wire spec), TROUBLESHOOTING.md,
                 RESEARCH.md (how the protocol was recovered),
                 CLIENT_FUNCTIONS.md (the client's key functions in assembly)
tests/           python -m unittest discover -s tests
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE): free to use, change and share for
non-commercial purposes. Commercial use needs separate permission.
