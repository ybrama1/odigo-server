"""Threaded TCP server: accept the client, pull out messages, call you back.

It decodes requests and hands them to your callback (see handlers.py),
which answers with `conn.reply(...)`. Everything is logged on the
"odigo_server" logger (INFO: connect, transport, each
message; WARNING: anything undecodable; DEBUG: raw bytes), so a client that
connects but sends nothing usable is visible.
"""

import logging
import socketserver
import threading
from typing import Callable

from . import responses, transport
from .decode import Message, decode_message
from .errors import DecodeError, FramingError, OdigoError
from .header import SIZE, Header, strip_auth_block
from .reader import DEFAULT_CHARSET

log = logging.getLogger("odigo_server")


class Connection(socketserver.StreamRequestHandler):
    """One client. Picks the transport from the first byte (0x4F = persistent
    TCP frame, 'P' = HTTP POST), then handles messages until it hangs up."""

    def setup(self) -> None:
        super().setup()
        self.peer = "%s:%s" % self.client_address[:2]
        self.transport: str | None = None
        self.reassembler = transport.Reassembler()
        self.next_msg_id = 0
        self.write_lock = threading.Lock()  # other connections push to us
        self.user_id: int | None = None  # set by Login

    def handle(self) -> None:
        log.info("[%s] connected", self.peer)
        try:
            self._receive()
        except (EOFError, ConnectionError) as exc:
            log.info("[%s] closed (%s)", self.peer, exc)
        except OdigoError as exc:
            self._fail(exc, "framing error")
        log.info("[%s] disconnected", self.peer)

    def _receive(self) -> None:
        first = self.rfile.peek(1)[:1]
        if first == bytes([transport.FRAME_MAGIC]):
            self.transport, read = "persistent TCP", transport.read_persistent_frame
        elif first == b"P":
            self.transport, read = "HTTP tunnel", transport.read_http_post
        elif first == b"G":  # the client fetches pictures by HTTP GET (/odigo/image...); we have none
            self.transport = "HTTP GET"
            log.info("[%s] %s", self.peer, self.rfile.readline(65536).decode("latin-1").strip())
            self.wfile.write(transport.NOT_FOUND)
            raise EOFError("answered 404")
        elif first:
            raise FramingError(f"unknown transport, first bytes {self.rfile.peek(16)[:16].hex(' ')}")
        else:
            raise EOFError("no data sent")
        log.info("[%s] transport: %s", self.peer, self.transport)
        while True:
            self._handle_message(read(self.rfile))

    def _handle_message(self, buffer: bytes) -> None:
        log.debug("[%s] message buffer: %s", self.peer, buffer.hex(" "))
        try:
            buffer = strip_auth_block(buffer)
            header = Header.parse(buffer[:SIZE])
            payload = self.reassembler.add(header, buffer[SIZE:])
            if payload is None:
                return  # more fragments to come
            message = decode_message(header, transport.decompress(header, payload),
                                     self.server.charset)
        except DecodeError as exc:
            return self._fail(exc, "undecodable message")
        log.info("[%s] %s (opcode %d)", self.peer, message.name, header.opcode)
        try:
            self.server.on_message(message, self)
        except Exception:  # a bug in one handler must not drop the client
            log.exception("[%s] handler for %s failed", self.peer, message.name)

    def send(self, buffer: bytes) -> None:
        """Send one message buffer back, framed for the transport the client used."""
        wrap = transport.http_reply if self.transport == "HTTP tunnel" else transport.persistent_frame
        try:
            with self.write_lock:
                self.wfile.write(wrap(buffer))
                self.wfile.flush()
        except OSError as exc:  # the peer is gone; its own thread will notice and clean up
            return log.info("[%s] not sent, connection lost (%s)", self.peer, exc)
        log.info("[%s] sent %d bytes", self.peer, len(buffer))

    def push(self, make: Callable[[int], bytes]) -> None:
        """Send a message built by `make` from a fresh msg_id."""
        self.next_msg_id += 1
        self.send(make(self.next_msg_id))

    def reply(self, request: Message, **fields) -> None:
        """Answer `request` with its response message (see responses.RESPONSES)."""
        self.push(lambda msg_id: responses.reply(request, msg_id, **fields))

    def ack(self, request: Message, as_response: bool = False) -> None:
        self.push(lambda msg_id: responses.ack(request, msg_id, as_response))

    def finish(self) -> None:
        if self.user_id is not None and self.server.on_disconnect:
            self.server.on_disconnect(self)
        super().finish()

    def _fail(self, exc: OdigoError, what: str) -> None:
        log.warning("[%s] %s: %s", self.peer, what, exc)
        if self.server.on_error:
            self.server.on_error(exc, self)


class OdigoServer(socketserver.ThreadingTCPServer):
    """Usage::

        server = OdigoServer(("0.0.0.0", 2562), lambda message, conn: print(message))
        server.serve_forever()
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        on_message: Callable[[Message, Connection], None],
        on_error: Callable[[Exception, Connection], None] | None = None,
        on_disconnect: Callable[[Connection], None] | None = None,
        charset: str = DEFAULT_CHARSET,
    ) -> None:
        super().__init__(address, Connection)
        self.on_message, self.on_error, self.on_disconnect = on_message, on_error, on_disconnect
        self.charset = charset
