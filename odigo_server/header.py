"""The 11-byte message header. [V CNwMessage::Encode 0x1002b5f0 / Decode 0x1002b760]

    u16 opcode (bit 0x8000 = payload is zlib; opcodes go up to 255)  u8 type  u32 msg_id
    u16 seq  u16 total_seq          all big-endian

type is 0x43 (the protocol version, CNwMessage::m_sProtocolVersion = 67) for
normal messages, 2 for ACK, 3 for NACK (chosen by this byte, not by the opcode
[V OdigoNetProt 0x10002611]). seq and total_seq are
fragment numbers, both at most 0x14.
"""

import struct
from dataclasses import dataclass

from .errors import DecodeError

SIZE = 11
PROTOCOL_VERSION, TYPE_ACK, TYPE_NACK = 0x43, 2, 3
MAX_FRAGMENT = 0x14
COMPRESSED = 0x8000   # bit 7 of the first byte [V OdigoNetProt 0x1000184b: test byte ptr [buf], 0x80]


def strip_auth_block(buffer: bytes) -> bytes:
    """Drop the block the client puts between the opcode and the rest of the
    header once it has our key: `str8 token (base64) | 16 bytes machine id |
    u64 counter`, 49 bytes in the one real capture (Registration). What it is
    for is [I]; it is recognised by the type byte not being where it belongs."""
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
