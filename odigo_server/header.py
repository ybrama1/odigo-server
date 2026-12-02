"""The 11-byte message header, all big-endian:

    u16 opcode (bit 0x8000 = payload is zlib)  u8 type  u32 msg_id  u16 seq  u16 total_seq

type is 0x43 (the protocol version) for normal messages, 2 for ACK, 3 for NACK.
seq and total_seq are fragment numbers.
"""

import struct
from dataclasses import dataclass

from .errors import DecodeError

SIZE = 11
PROTOCOL_VERSION, TYPE_ACK, TYPE_NACK = 0x43, 2, 3
MAX_FRAGMENT = 0x14
COMPRESSED = 0x8000   # high bit of the opcode word


def strip_auth_block(buffer: bytes) -> bytes:
    """Drop the auth block the client inserts after the opcode once it has
    our key: `str8 token | 16 bytes machine id | u64 counter`. Recognised by
    the type byte being out of place."""
    if len(buffer) > 3 and buffer[2] not in (PROTOCOL_VERSION, TYPE_ACK, TYPE_NACK):
        return buffer[:2] + buffer[3 + buffer[2] + 16 + 8:]
    return buffer


@dataclass(frozen=True)
class Header:
    opcode: int
    type: int
    msg_id: int
    seq: int
    total_seq: int
    compressed: bool

    @classmethod
    def parse(cls, data: bytes) -> "Header":
        if len(data) < SIZE:
            raise DecodeError(f"header needs {SIZE} bytes, got {len(data)}")
        raw_opcode, type_, msg_id, seq, total = struct.unpack(">HBIHH", data[:SIZE])
        if seq > MAX_FRAGMENT or total > MAX_FRAGMENT:
            raise DecodeError(f"fragment numbers out of range: {seq}/{total}")
        return cls(raw_opcode & ~COMPRESSED, type_, msg_id, seq, total,
                   bool(raw_opcode & COMPRESSED))

    def pack(self) -> bytes:
        return struct.pack(">HBIHH", self.opcode | (COMPRESSED if self.compressed else 0),
                           self.type, self.msg_id, self.seq, self.total_seq)

    @classmethod
    def new(cls, opcode: int, msg_id: int, type_: int = PROTOCOL_VERSION) -> "Header":
        """A header for a single-fragment, uncompressed message."""
        return cls(opcode, type_, msg_id, 1, 1, False)

