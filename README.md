# odigo_server

A receive-only Python server for the Odigo 3.0 (2001) client protocol,
reverse-engineered from the client binaries. It accepts the client's
connection, decodes every request and hands you a `Message`. It never
replies. No dependencies (Python 3.10+).

## Run

```
python -m odigo_server              # ports 2562 (persistent TCP) and 80 (HTTP tunnel)
python -m odigo_server --port 2562  # one port, no admin rights needed
python -m odigo_server -v           # also log raw bytes
```

As a library:

```python
from odigo_server import OdigoServer

server = OdigoServer(("0.0.0.0", 2562), lambda message, conn: print(message.name, message.fields))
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
  server.py      accept clients, detect transport, call you back
  transport.py   persistent-TCP and HTTP framing, fragments, zlib
  header.py      11-byte header
  decode.py      header + body -> Message
  schema.py      field language + interpreter (70 lines)
  messages.py    every request, one line each, with binary evidence
  reader.py      wire primitives
  clientconfig.py  patch Config\pen
  cli.py         python -m odigo_server
docs/            ARCHITECTURE.md (why), PROTOCOL.md (wire spec), TROUBLESHOOTING.md
tests/           python -m unittest discover -s tests
```

Evidence marks: `[V]` verified in the disassembly (address given), `[I]`
inferred. Unknown fields keep their object offset as name (`f_70`).
