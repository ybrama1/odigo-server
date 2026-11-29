"""The 11-byte Odigo message header.

Wire layout (big-endian), verified against CNwMessage::Encode /
CNwMessage::Decode in OdigoMsg.dll:

    offset  size  field
    0       2     opcode (u16). Bit 7 of byte 0 is the compression flag:
                  when set, the payload after the header is a zlib stream
                  (OdigoZ.dll = zlib 1.1.3); the receiver clears the bit
                  after decompression. [V OdigoNetProt 0x1000184b-0x10001926]
    2       1     type/version byte. 0x43 for normal messages
                  (CNwMessage::Encode writes 0x43). 2 = ACK
                  (CNwMessage::m_sAck), 3 = NACK (m_sNack) - the ACK/NACK
                  classes are chosen by this byte, not by the opcode.
                  [V OdigoNetProt 0x10002611-0x1000264b]
    3       4     message id (u32)
    7       2     sequence number of this fragment (u16)
    9       2     total number of fragments (u16)

CNwMessage::Decode rejects seq > 0x14 and total_seq > 0x14 with
CNwMessageDecodingException. [V OdigoMsg 0x1002b760]
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .exceptions import MessageDecodingError

HEADER_SIZE = 11

TYPE_ACK = 2        # CNwMessage::m_sAck  [V OdigoMsg data export]
TYPE_NACK = 3       # CNwMessage::m_sNack [V OdigoMsg data export]
TYPE_NORMAL = 0x43  # written by CNwMessage::Encode [V OdigoMsg 0x1002b5f0]

MAX_SEQ = 0x14  # seq and total_seq upper bound [V OdigoMsg 0x1002b760]

COMPRESSED_FLAG = 0x80  # bit 7 of header byte 0 [V OdigoNetProt 0x1000184b]


@dataclass
class MessageHeader:
    opcode: int
    type_ver: int
    msg_id: int
    seq: int
    total_seq: int
    compressed: bool = False

    @classmethod
    def parse(cls, data: bytes) -> "MessageHeader":
        if len(data) < HEADER_SIZE:
            raise MessageDecodingError(
                f"header needs {HEADER_SIZE} bytes, got {len(data)}"
            )
        raw_opcode, type_ver, msg_id, seq, total_seq = struct.unpack(
            ">HBIHH", data[:HEADER_SIZE]
        )
        compressed = bool(raw_opcode & COMPRESSED_FLAG)
        opcode = raw_opcode & ~COMPRESSED_FLAG
        # CNwMessage::Decode validation [V OdigoMsg 0x1002b760]
        if seq > MAX_SEQ or total_seq > MAX_SEQ:
            raise MessageDecodingError(
                f"fragment numbers out of range: seq={seq} total_seq={total_seq}"
            )
        return cls(opcode, type_ver, msg_id, seq, total_seq, compressed)

    def build(self) -> bytes:
        """Serialize (used by tests and fixtures)."""
        opcode = self.opcode | (COMPRESSED_FLAG if self.compressed else 0)
        return struct.pack(
            ">HBIHH", opcode, self.type_ver, self.msg_id, self.seq, self.total_seq
        )

    @property
    def is_ack(self) -> bool:
        return self.type_ver == TYPE_ACK

    @property
    def is_nack(self) -> bool:
        return self.type_ver == TYPE_NACK
