"""Socket receiver: HTTP tunnel framing, decompression, reassembly,
dispatch.

Transport, verified against the original client:

  * The client tunnels every message through an HTTP/1.0 POST on a
    persistent connection: a request line
    ``POST http://<host>:<port> HTTP/1.0`` followed by headers
    (Accept, User-Agent, Proxy-Connection, Content-type) and
    ``Content-length: <n>``; lines end with a mix of \\r\\n and \\n.
    The body is exactly one message buffer.
    [V OdigoNet CTcpNetConnection, SendRequest/ExtractMessage 0x10005280]
  * If bit 7 of header byte 0 is set, the payload after the 11-byte
    header is a zlib stream (OdigoZ.dll = zlib 1.1.3).
    [V OdigoNetProt 0x1000184b-0x10001926]
  * Messages may be split into up to 20 fragments (header seq /
    total_seq, both <= 0x14). Fragments of one message share its
    msg_id; the original tracks them in a bitset keyed by seq and
    reassembles. [V OdigoNetProt 0x100017aa-0x10001816]
    Concatenation order (payloads in seq order) is [I].

This module only RECEIVES. It never writes a response to the socket,
per the task definition.
"""

from __future__ import annotations

import socket
import socketserver
import zlib
from typing import Callable

from .exceptions import FramingError, MessageDecodingError, OdigoError
from .header import HEADER_SIZE, MessageHeader
from .messages.base import CNwMessage
from .registry import decode_message


# ----------------------------------------------------------------------
# HTTP tunnel framing
# ----------------------------------------------------------------------
def read_http_request(stream, max_header: int = 65536) -> tuple[dict, bytes]:
    """Read one POST request from a binary stream (socket.makefile).

    Returns (headers, body). Header names are lower-cased; parsing of the
    content length is case-insensitive, mirroring the original client
    (which scans for "content-length: " case-insensitively).
    [V OdigoNet 0x10005280]
    """
    headers: dict[str, str] = {}
    total = 0
    request_line = stream.readline(max_header)
    if not request_line:
        raise EOFError("connection closed")
    total += len(request_line)
    while True:
        line = stream.readline(max_header)
        if not line:
            raise EOFError("connection closed mid-headers")
        total += len(line)
        if total > max_header:
            raise FramingError("HTTP header block too large")
        line = line.rstrip(b"\r\n")
        if not line:
            break
        name, sep, value = line.partition(b":")
        if sep:
            headers[name.decode("latin-1").strip().lower()] = value.decode(
                "latin-1"
            ).strip()
    if "content-length" not in headers:
        raise FramingError("POST without Content-length")
    try:
        length = int(headers["content-length"])
    except ValueError as exc:
        raise FramingError(f"bad Content-length: {headers['content-length']!r}") from exc
    body = b""
    while len(body) < length:
        chunk = stream.read(length - len(body))
        if not chunk:
            raise EOFError("connection closed mid-body")
        body += chunk
    return headers, body


# ----------------------------------------------------------------------
# Fragment reassembly
# ----------------------------------------------------------------------
class FragmentReassembler:
    """Reassembles multi-fragment messages by msg_id.

    [V fragment tracking by seq bitset, OdigoNetProt 0x100017aa-0x10001816;
    concat in seq order is I]
    """

    def __init__(self) -> None:
        # msg_id -> (total_seq, {seq: payload})
        self._pending: dict[int, tuple[int, dict[int, bytes]]] = {}

    def feed(self, header: MessageHeader, payload: bytes) -> bytes | None:
        """Returns the full payload when the last fragment arrives, else
        None. Single-fragment messages pass straight through."""
        if header.total_seq <= 1:
            return payload
        total, parts = self._pending.setdefault(
            header.msg_id, (header.total_seq, {})
        )
        if header.total_seq != total:
            raise MessageDecodingError(
                f"total_seq changed mid-message for msg_id {header.msg_id}"
            )
        parts[header.seq] = payload
        if len(parts) < total:
            return None
        del self._pending[header.msg_id]
        return b"".join(parts[s] for s in sorted(parts))


# ----------------------------------------------------------------------
# Per-message pipeline
# ----------------------------------------------------------------------
def decode_wire_message(data: bytes, charset: str = "cp1255") -> CNwMessage:
    """One full message buffer -> message object (header, no fragments).

    Handles the compression flag. Fragmented messages must go through
    FragmentReassembler first.
    """
    header = MessageHeader.parse(data[:HEADER_SIZE])
    payload = data[HEADER_SIZE:]
    if header.compressed:
        try:
            payload = zlib.decompress(payload)  # [V] standard zlib stream
        except zlib.error as exc:
            raise MessageDecodingError(f"zlib payload failed: {exc}") from exc
    return decode_message(header, payload, charset)


# ----------------------------------------------------------------------
# Server
# ----------------------------------------------------------------------
MessageCallback = Callable[[CNwMessage, "OdigoConnection"], None]
ErrorCallback = Callable[[Exception, "OdigoConnection"], None]


class OdigoConnection:
    """One persistent client connection. Reads POST after POST and
    dispatches every complete message to the callback. Never replies."""

    def __init__(
        self,
        sock: socket.socket,
        on_message: MessageCallback,
        on_error: ErrorCallback | None = None,
        charset: str = "cp1255",
    ) -> None:
        self.sock = sock
        self.on_message = on_message
        self.on_error = on_error
        self.charset = charset
        self.reassembler = FragmentReassembler()

    def serve_forever(self) -> None:
        stream = self.sock.makefile("rb")
        try:
            while True:
                try:
                    _, body = read_http_request(stream)
                except EOFError:
                    break
                self._handle_body(body)
        finally:
            stream.close()

    def _handle_body(self, body: bytes) -> None:
        try:
            header = MessageHeader.parse(body[:HEADER_SIZE])
            payload = body[HEADER_SIZE:]
            if header.compressed:
                payload = zlib.decompress(payload)
            full = self.reassembler.feed(header, payload)
            if full is None:
                return  # waiting for more fragments
            msg = decode_message(header, full, self.charset)
            self.on_message(msg, self)
        except OdigoError as exc:
            if self.on_error is not None:
                self.on_error(exc, self)
            else:
                raise


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: "OdigoServer" = self.server  # type: ignore[assignment]
        conn = OdigoConnection(
            self.request,
            server.on_message,
            server.on_error,
            server.charset,
        )
        conn.serve_forever()


class OdigoServer(socketserver.ThreadingTCPServer):
    """Threaded TCP server speaking the Odigo HTTP tunnel.

    Usage:
        server = OdigoServer(("0.0.0.0", 5190), on_message=lambda m, c: print(m))
        server.serve_forever()
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        on_message: MessageCallback,
        on_error: ErrorCallback | None = None,
        charset: str = "cp1255",
    ) -> None:
        self.on_message = on_message
        self.on_error = on_error
        self.charset = charset
        super().__init__(address, _Handler)
