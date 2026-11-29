"""Socket receiver: transport framing, decompression, reassembly,
dispatch.

The original client has TWO transports to its server, both TCP only
(OdigoNet.dll imports no sendto/recvfrom; the "CUdpManager" class name is
historical). Which one it uses depends on the user's connection
preference (direct vs proxy/firewall). This receiver detects the
transport per connection from the first byte, so one listener serves both:

  * Persistent TCP (direct connection, default port Network.OdigoPort =
    2562): every message is framed as
    ``'O' (0x4F) | u16 BE 1 | u16 BE length | <message buffer>``.
    [V OdigoNet CTcpNetConnection::SendData 0x100046c0 builds the frame;
    CTcpNetConnection::PersistentListener 0x10004a80 parses 'O' frames
    (and 'H' 0x48 frames, meaning unknown [I])]
  * HTTP tunnel (proxy/firewall, port Network.OdigoTcpPort = 80): the
    client tunnels every message through an HTTP/1.0 POST on a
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

import logging
import socket
import socketserver
import zlib
from typing import Callable

from .exceptions import FramingError, MessageDecodingError, OdigoError
from .header import HEADER_SIZE, MessageHeader
from .messages.base import CNwMessage
from .registry import decode_message

log = logging.getLogger("odigo_server")

#: First byte of a persistent-TCP frame / of an HTTP "POST" request.
#: [V OdigoNet 0x100046f9 stores 0x4f at frame offset 0]
PERSISTENT_FRAME_MAGIC = 0x4F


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
# Persistent TCP framing
# ----------------------------------------------------------------------
PERSISTENT_PREFIX_SIZE = 5
PERSISTENT_MAX_FRAME = 0x2000  # [V OdigoNet 0x10004be7: client rejects >= 0x2000]


def read_persistent_frame(stream) -> tuple[int, int, bytes]:
    """Read one persistent-TCP frame from a binary stream.

    Layout: ``type(1) | a(u16 BE) | length(u16 BE) | body(length)``.
    Returns (type, a, body). Client requests carry type 0x4F ('O') and
    a == 1 [V OdigoNet CTcpNetConnection::SendData 0x100046c0]. The
    meaning of ``a`` is not established [I: protocol version or channel].
    """
    prefix = _read_exact(stream, PERSISTENT_PREFIX_SIZE, allow_eof=True)
    if prefix is None:
        raise EOFError("connection closed")
    ftype = prefix[0]
    a = int.from_bytes(prefix[1:3], "big")
    length = int.from_bytes(prefix[3:5], "big")
    if a + length + 6 >= PERSISTENT_MAX_FRAME:
        raise FramingError(
            f"persistent frame too large (a={a}, length={length}); "
            "the original client drops these too"
        )
    body = _read_exact(stream, length) if length else b""
    return ftype, a, body


def _read_exact(stream, n: int, allow_eof: bool = False) -> bytes | None:
    data = b""
    while len(data) < n:
        chunk = stream.read(n - len(data))
        if not chunk:
            if allow_eof and not data:
                return None
            raise EOFError("connection closed mid-frame")
        data += chunk
    return data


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


def _describe_peer(sock: socket.socket) -> str:
    """"ip:port" for TCP peers, "?" when the address is not a TCP one."""
    try:
        addr = sock.getpeername()
    except OSError:
        return "?"
    if isinstance(addr, tuple) and len(addr) >= 2:
        return f"{addr[0]}:{addr[1]}"
    return "?"


def hexdump(data: bytes, limit: int = 64) -> str:
    shown = data[:limit]
    text = " ".join(f"{b:02x}" for b in shown)
    return text + (f" ... (+{len(data) - limit} bytes)" if len(data) > limit else "")


class OdigoConnection:
    """One client connection. Detects the transport (persistent TCP or
    HTTP tunnel) from the first byte, then dispatches every complete
    message to the callback. Never replies.

    Every step is logged on the ``odigo_server`` logger: INFO for
    connect, transport and disconnect, DEBUG for raw frames, WARNING for
    anything that could not be decoded. A client that connects but sends
    nothing decodable is therefore visible, not silent.
    """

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
        self.transport: str | None = None  # "persistent" | "http"
        self.peer = _describe_peer(sock)

    def serve_forever(self) -> None:
        log.info("[%s] connected", self.peer)
        stream = self.sock.makefile("rb")
        try:
            first = stream.peek(1)[:1]
            if not first:
                log.info("[%s] closed without sending data", self.peer)
                return
            if first[0] == PERSISTENT_FRAME_MAGIC:
                self.transport = "persistent"
                self._serve_persistent(stream)
            elif first == b"P":
                self.transport = "http"
                self._serve_http(stream)
            else:
                log.warning(
                    "[%s] unknown transport, first bytes: %s",
                    self.peer, hexdump(stream.peek(32)),
                )
                self._report(FramingError("unrecognised transport"))
                return
        except (EOFError, ConnectionError, OSError) as exc:
            log.info("[%s] connection ended (%s)", self.peer, exc)
        except OdigoError as exc:
            log.warning("[%s] framing error: %s", self.peer, exc)
            self._report(exc)
        finally:
            stream.close()
            log.info("[%s] disconnected", self.peer)

    def _serve_persistent(self, stream) -> None:
        log.info("[%s] transport: persistent TCP framing", self.peer)
        while True:
            ftype, a, body = read_persistent_frame(stream)
            log.debug("[%s] frame type=0x%02x a=%d len=%d: %s",
                      self.peer, ftype, a, len(body), hexdump(body))
            if ftype != PERSISTENT_FRAME_MAGIC:
                log.info("[%s] non-data frame type=0x%02x ignored", self.peer, ftype)
                continue
            self._handle_body(body)

    def _serve_http(self, stream) -> None:
        log.info("[%s] transport: HTTP tunnel (POST)", self.peer)
        while True:
            _, body = read_http_request(stream)
            log.debug("[%s] POST body len=%d: %s", self.peer, len(body), hexdump(body))
            self._handle_body(body)

    def _report(self, exc: Exception) -> None:
        if self.on_error is not None:
            self.on_error(exc, self)

    def _handle_body(self, body: bytes) -> None:
        try:
            header = MessageHeader.parse(body[:HEADER_SIZE])
            payload = body[HEADER_SIZE:]
            log.info("[%s] message opcode=%d msg_id=%d frag=%d/%d",
                     self.peer, header.opcode, header.msg_id,
                     header.seq, header.total_seq)
            if header.compressed:
                payload = zlib.decompress(payload)
            full = self.reassembler.feed(header, payload)
            if full is None:
                return  # waiting for more fragments
            msg = decode_message(header, full, self.charset)
            self.on_message(msg, self)
        except (OdigoError, zlib.error) as exc:
            log.warning("[%s] could not decode message: %s (raw: %s)",
                        self.peer, exc, hexdump(body))
            if self.on_error is not None:
                self.on_error(exc, self)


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
    """Threaded TCP server for the Odigo client. Accepts both client
    transports (persistent TCP on 2562, HTTP tunnel on 80) on whatever
    port it is bound to.

    Usage:
        server = OdigoServer(("0.0.0.0", 2562), on_message=lambda m, c: print(m))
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
