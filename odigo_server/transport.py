"""Message buffers in and out of a socket stream.

The client reaches its server over TCP in one of two ways (OdigoNet imports
no sendto/recvfrom; the class name "CUdpManager" is historical). Which one is
the user's connection preference, so a server must accept both:

* Persistent TCP, port Network.OdigoPort (2562). Each message is a frame
  ``0x4F | u16 1 | u16 length | message`` (the client sending).
  [V CTcpNetConnection::SendData 0x100046c0, PersistentListener 0x10004a80]
* HTTP tunnel, port Network.OdigoTcpPort (80). Each message is the body of
  an HTTP/1.0 POST on a long-lived connection. [V SendHttpData 0x10004750]

Then: bit 0x8000 of the u16 opcode (bit 7 of the first byte) means the payload is zlib [V OdigoNetProt
0x1000184b], and a message may be split into up to 20 fragments sharing a
msg_id [V 0x100017aa]; fragments are joined in seq order [I].
"""

import struct
import zlib

from .errors import DecodeError, FramingError
from .header import Header

FRAME_MAGIC = 0x4F  # 'O'
MAX_FRAME = 0x2000  # the client itself drops frames at or above this [V 0x10004be7]
MAX_HTTP_BODY = 0x10000  # our own limit, so a bad Content-length cannot make us allocate gigabytes
MAX_MESSAGE = 0x100000   # likewise for a decompressed message


def read_exact(stream, n: int) -> bytes:
    data = stream.read(n)
    if len(data) < n:
        raise EOFError("connection closed mid-frame")
    return data


def read_persistent_frame(stream) -> bytes:
    """One persistent-TCP frame -> its message. Raises EOFError at end of stream."""
    prefix = stream.read(5)
    if not prefix:
        raise EOFError("connection closed")
    if len(prefix) < 5:
        raise EOFError("connection closed mid-frame")
    channel = int.from_bytes(prefix[1:3], "big")  # always 1 from this client; meaning [I]
    length = int.from_bytes(prefix[3:5], "big")
    if prefix[0] != FRAME_MAGIC:
        raise FramingError(f"unexpected frame type 0x{prefix[0]:02x}")
    if channel + length + 6 >= MAX_FRAME:
        raise FramingError(f"frame too large ({length} bytes)")
    return read_exact(stream, length)


def persistent_frame(buffer: bytes) -> bytes:
    """Wrap a message for the client. Its reader takes `0x4F | u16 extra | u16 length |
    extra bytes | message` and throws the extra bytes away [V PersistentListener
    0x10004a80], so we send none. (Its own frames carry 1 there [V SendData 0x100046c0].)"""
    return bytes([FRAME_MAGIC]) + struct.pack(">HH", 0, len(buffer)) + buffer


def http_reply(buffer: bytes) -> bytes:
    """Wrap a message for the HTTP tunnel: "200 OK", a Content-length, a blank
    line, the body [V GetHttpReply 0x10005280]."""
    return b"HTTP/1.0 200 OK\r\nContent-length: %d\r\n\r\n" % len(buffer) + buffer


NOT_FOUND = b"HTTP/1.0 404 Not Found\r\nContent-length: 0\r\n\r\n"  # answer to the client's picture GETs [I]


def read_http_post(stream) -> bytes:
    """One HTTP POST -> its body. Raises EOFError at end of stream."""
    if not stream.readline(65536):
        raise EOFError("connection closed")
    length = None
    for _ in range(100):  # header lines, ended by an empty line
        line = stream.readline(65536)
        if not line:
            raise EOFError("connection closed mid-headers")
        if not line.strip():
            break
        name, _, value = line.decode("latin-1").partition(":")
        if name.strip().lower() == "content-length":
            length = int(value) if value.strip().isdigit() else None
    if length is None or length > MAX_HTTP_BODY:
        raise FramingError("POST without a valid Content-length")
    return read_exact(stream, length)


class Reassembler:
    """Joins fragments of one message; single-fragment messages pass through."""

    def __init__(self) -> None:
        self._parts: dict[int, dict[int, bytes]] = {}

    def add(self, header: Header, payload: bytes) -> bytes | None:
        """The whole payload once the last fragment arrived, else None."""
        if header.total_seq <= 1:
            return payload
        parts = self._parts.setdefault(header.msg_id, {})
        parts[header.seq] = payload
        if len(parts) < header.total_seq:
            return None
        del self._parts[header.msg_id]
        return b"".join(parts[seq] for seq in sorted(parts))


def decompress(header: Header, payload: bytes) -> bytes:
    if not header.compressed:
        return payload
    try:
        inflater = zlib.decompressobj()
        data = inflater.decompress(payload, MAX_MESSAGE)
    except zlib.error as exc:
        raise DecodeError(f"bad zlib payload: {exc}") from exc
    if inflater.unconsumed_tail:
        raise DecodeError("decompressed message is too large")
    return data
