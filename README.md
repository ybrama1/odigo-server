# odigo_server

A Python server for the Odigo 3.0 (2001) client protocol,
reverse-engineered from the client binaries. It accepts the client's
connection, decodes requests, and answers them from a SQLite user store.
It is built up in stages toward a server a real client can use (see
Status). No dependencies (Python 3.10+).

## Status

| Stage | What | State |
|---|---|---|
| 0 | AuthRequest answered with the server RSA key (the client sends this first) | done; first real-client log fixed this |
| 1 | Register, log in, keep-alive, user storage | done, untested against the real client |
| 2 | Presence and friend list (add/remove, online state, pushes) | done, untested against the real client |
| 3 | Instant messages between two clients, ACKs, offline messages | done, untested against the real client |
| 4 | User details (GetUser, GetUserNetDetails) | done, untested against the real client |
| 5 | Offline poll (empty), user search by nickname, chat partners list, chat mode, picture GET, Reconnect, ads/plugins/new-friends stubs | done, untested against the real client; which users ChatPartnersQuery returns is assumed |
| 6 | Built-in bot user (`bot.py`): always online, in search/friends/ChatPartnersQuery, answers text messages | done, tested only against our own byte-level client |

Verified means checked against the client's disassembly (`[V]` in the
docs); every stage is still untested against the real client's behaviour
unless a real log says otherwise (the AuthRequest and Login steps are the
ones a real log has confirmed). Wire layouts are mostly `[V]`; what the
server should *decide* (who ChatPartnersQuery returns, what the client does
with a refusal) is `[I]`.

## Known limits

* Requests carry a user id the server believes; it does not check that it
  belongs to the connection (the real client may use a new connection per
  request over the HTTP tunnel, so a strict check could break it). Fine on a
  private network, not on the internet.
* Nothing is encrypted after the key exchange, as in the original protocol.
* Not answered: UserDetailsSync, PositionUpdate, CheckPresence,
  SynchronizeFriendList and the graph queries (layouts not decoded).

## The bot

User 99999, "Odigo Bot", is made at start-up. It is always online, found by
search, friend list and chat-partner list like any user, and answers every
plain text message sent to it. To change its reply, edit `answer(text)` in
`odigo_server/bot.py`; nothing else needs to change.

## Run

Needs Python 3.10+ and nothing else.

```
python -m odigo_server              # ports 2562 (persistent TCP) and 80 (HTTP tunnel)
python -m odigo_server --port 2562  # one port, no admin rights needed
python -m odigo_server -v           # also log raw bytes
python -m odigo_server --db my.db   # user database file (default odigo.db)
```

As a library:

```python
from odigo_server import OdigoServer
from odigo_server.handlers import Handlers
from odigo_server.store import Store

handlers = Handlers(Store("odigo.db"))   # or any function (message, conn) -> None
server = OdigoServer(("0.0.0.0", 2562), handlers)
server.serve_forever()
```

`message.name` is e.g. `Login`; fields are `message.fields["user_id"]` or
`message.user_id`; `message.unparsed` holds bytes no field covered.

## Point the real client at it

The client reads its server from `<Odigo>\Config\pen`, shipped as
`fet.odigo.com` / `216.33.42.72` (both dead), so it never reaches you. Close
Odigo, then:

```
python -m odigo_server.clientconfig "C:\Program Files (x86)\Odigo\Config\pen" redirect 127.0.0.1
```

(writes `pen.bak`; `restore` undoes it; `show` prints the keys). Start the
server, then Odigo. Alternative: add `127.0.0.1 fet.odigo.com` to the hosts
file. Nothing printed? See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Layout

```
odigo_server/
  server.py      accept clients, detect transport, call the handlers
  handlers.py    what the server does with each request (one method each)
  store.py       SQLite users
  auth.py        the login password hash the real client sends
  bot.py         the built-in bot user; `answer()` is its reply
  responses.py   server -> client layouts and message builders
  transport.py   persistent-TCP and HTTP framing (both ways), fragments, zlib
  header.py      11-byte header
  decode.py      header + body -> Message
  keys.py        the server RSA key sent in the AuthRequest reply
  schema.py      field language: reads and writes it
  messages.py    every request, one line each, with binary evidence
  reader.py      wire primitives
  clientconfig.py  patch Config\pen
  cli.py         python -m odigo_server
docs/            ARCHITECTURE.md (why), PROTOCOL.md (wire spec), TROUBLESHOOTING.md
tests/           python -m unittest discover -s tests
```

Evidence marks: `[V]` verified in the disassembly (address given), `[I]`
inferred. Unknown fields keep their object offset as name (`f_70`).
