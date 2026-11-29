# Architecture

The goal is small: take bytes from a socket and turn each client request
into an object you can read. The code is split along that path, one file per
step, and the protocol itself is data.

```
socket -> server.py     accept, detect transport, log, call you back
       -> transport.py  frames / HTTP POST -> message buffer; fragments; zlib
       -> header.py     the 11-byte header
       -> decode.py     header + body -> Message
          schema.py     the field language and its interpreter
          messages.py   every request as one line of fields
          reader.py     big-endian primitives, bounds-checked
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

**Only what the client sends.** The server receives; it has no encoders and
no response classes. Types that are never sent by the client are not here.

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
`OdigoServer` on a local port; `test_clientconfig.py` covers the pen file.
Run: `python -m unittest discover -s tests`.
