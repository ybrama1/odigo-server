# Architecture

The goal is small: take bytes from a socket, turn each client request into
an object, act on it, and write the answer back. The code follows that path,
one file per step, and the protocol itself is data.

```
in:   server.py     accept, detect transport, log, call the handlers
      transport.py  frames / HTTP POST -> message buffer; fragments; zlib
      header.py     the 11-byte header (parse and pack)
      decode.py     header + body -> Message
      messages.py   every request as one line of fields
      reader.py     big-endian primitives, bounds-checked
act:  handlers.py   one on_<Message> method each; store.py keeps users
      auth.py       the login password hash; bot.py the built-in bot user
out:  responses.py  reply layouts and message builders
      transport.py  framing back to the client
both: schema.py     the field language: decode_fields reads it, encode_fields writes it
```

## Why these choices

**Messages are data, not classes.** The original C++ has about 60 classes,
each with an Encode that writes fields in a fixed order. Porting them one
class per message gave ~1,500 lines of near-identical `read_x()` calls and a
deep inheritance tree for what is, on the wire, a flat list of fields.
`messages.py` states each layout as a string (`"user_id:u64 name:str8"`), and
`schema.py` (70 lines) reads any of them. Adding or fixing a message is a
one-line edit, and the evidence (address of the client's Encode) sits next
to it.

**Shared prefixes are strings.** The class chain Request -> Update ->
Authenticated is three string constants joined with `+`.

**Optional tails use `?`.** Different client versions append optional fields.
The peer's version is unknown while decoding, so fields after a `?` are read
only while bytes remain. Anything a block does not consume is kept
(`unparsed`), never dropped.

**One field language, both directions.** `schema.py` reads and writes the
same strings, and a round-trip test keeps the two in step (it found a real
bug: `utf` was written in the ANSI code page). `responses.py` lists each
response layout as a field string. Layouts are checked against the
client's Decode and Encode functions, not guessed.

**Handlers are methods named after messages.** (Instant messages share one
method: the part of the name before the colon.) `Handlers.on_Login` etc.
return the fields of the reply; `Connection.reply` adds the header and the
transport framing. A request with no method is only logged, so unfinished
features fail visibly instead of answering wrongly.

**Presence lives in memory, friends on disk.** `Handlers.online` maps user id
to its connection (one map for both ports). When someone logs in or their
connection ends, `_announce` pushes a notification to every online user who
has them as a friend. Connections lock their writes because other
connections push to them.

**Messages are relayed, not rebuilt.** `Message.body` keeps the decompressed
bytes, so an instant message goes to the recipient exactly as the sender
encoded it (the sender already put its own details in). Offline messages are
stored as the opaque blob the client built and handed back the same way,
numbered 1, 2, ... per recipient; a KeepAlive that reports sequence N lets the
server drop everything up to N.

**The password never crosses the wire.** The client sends an MD5 of a fixed
prefix, the password and part of our key. `auth.py` repeats that, so the
server compares hashes against the stored secret. It is a function of its
own because it is the one piece of the protocol that is arithmetic, not layout.

**The bot is an ordinary user row.** A row in `users` (made at start-up)
gets search, GetUser, friend presence and ChatPartnersQuery for free, with no
special case in those paths. Only two things know it exists: `_is_online`
(always true) and `_bot_listens` (ACK, then a text reply from `bot.answer`).
Swapping in an AI means changing that one function.

**Storage is one SQLite file.** `store.py` keeps users (id, login hash,
names), friend pairs, offline messages and the server key. Standard library
only, readable with any SQLite tool. The file is created private (0600 on
POSIX) because it holds the server's private key. The registration secret is
stored only as the hash the client will send at login: a stolen database does
not reveal the password, but the hash alone still logs in (that is how the
client's protocol works, so it is not a fix for that).

**Hostile input is bounded.** Frames, HTTP bodies and decompressed messages
have size limits, a handler that raises is logged and the client stays
connected, and a write to a closed socket is not an error.

**One listener, two transports.** The client picks persistent TCP or an
HTTP tunnel by user preference, so `Connection` looks at the first byte
(0x4F or 'P') and uses the matching reader from `transport.py`.

**Nothing fails silently.** Connect, transport, each message and each
decode error are logged (`odigo_server` logger) and bad input reaches
`on_error`. Early versions swallowed errors in the handler thread, which is
why a misconfigured client looked like a dead server.

## Tests

`tests/wire.py` is a separate encoder written from the spec, so decoding is
checked against the spec and not against itself. `test_decode.py` covers
primitives, header, representative messages, optional tails and the instant
family; `test_transport.py` covers both framings, fragments, zlib and a real
`OdigoServer` on a local port (it waits for each arrival, so it does not depend on timing);
`test_handlers.py` runs whole conversations (login, friends, messages, the bot) over real sockets; `test_clientconfig.py` covers the pen file.
Run: `python -m unittest discover -s tests`.
