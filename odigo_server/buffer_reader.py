"""Bounds-checked big-endian primitive reader.

Direct mirror of OdigoMsg!CBufferReader. Every method below was verified
against the disassembly of the original DLL (addresses on each method);
all integer types are big-endian on the wire.

Verification legend used throughout the package:
  [V <module> 0x<address>]  verified against the original binary
  [I]                       inferred (no direct binary proof; documented)
"""

from __future__ import annotations

import struct

from .exceptions import MessageDecodingError


class BufferReader:
    """Reads the Odigo wire primitives from a bytes buffer.

    Mirrors CBufferReader: reads advance an internal cursor and every
    read is bounds-checked; a short buffer raises MessageDecodingError
    (the original throws CNwMessageDecodingException).
    """

    def __init__(self, data: bytes, charset: str = "cp1255") -> None:
        self._data = bytes(data)
        self._pos = 0
        # ANSI strings are raw bytes on the wire; the original client
        # interprets them in the local ANSI code page. For the Israeli
        # user base of Odigo this was typically windows-1255, but the
        # binary never enforces it. [I] - configurable here.
        self.charset = charset

    # ------------------------------------------------------------------
    @property
    def position(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def seek(self, pos: int) -> None:
        """Reset the cursor (used for bounded rollback when an optional
        tail turns out not to be present)."""
        if not 0 <= pos <= len(self._data):
            raise MessageDecodingError(f"seek out of range: {pos}")
        self._pos = pos

    def _need(self, n: int) -> None:
        if self.remaining < n:
            raise MessageDecodingError(
                f"buffer underrun: need {n} bytes, have {self.remaining} "
                f"(offset {self._pos})"
            )

    # ------------------------------------------------------------------
    # Integer primitives. All big-endian. [V OdigoMsg CBufferReader]
    # ------------------------------------------------------------------
    def read_byte(self) -> int:
        """u8. [V OdigoMsg 0x10016b60 family]"""
        self._need(1)
        v = self._data[self._pos]
        self._pos += 1
        return v

    def read_short(self) -> int:
        """u16 big-endian. [V OdigoMsg CBufferReader::ReadShort]"""
        self._need(2)
        v = struct.unpack_from(">H", self._data, self._pos)[0]
        self._pos += 2
        return v

    def read_long(self) -> int:
        """u32 big-endian. ReadInt and ReadLong are byte-identical in the
        binary (ICF-folded). [V OdigoMsg 0x10016bb0]"""
        self._need(4)
        v = struct.unpack_from(">I", self._data, self._pos)[0]
        self._pos += 4
        return v

    # ReadInt is the same operation; kept as an alias to match the
    # original API surface (ResponseMessage::Decode calls ReadInt).
    read_int = read_long

    def read_long_long(self) -> int:
        """u64 big-endian, high dword first (standard network order;
        NOT the little-endian-dword-pair layout some Odigo docs claim).
        [V OdigoMsg CBufferReader::ReadLongLong]"""
        self._need(8)
        hi, lo = struct.unpack_from(">II", self._data, self._pos)
        self._pos += 8
        return (hi << 32) | lo

    def read_boolean(self) -> bool:
        """1 byte on the wire; True iff the byte == 1.
        [V OdigoMsg CBufferReader::ReadBoolean]"""
        return self.read_byte() == 1

    def read_float(self) -> float:
        """32-bit IEEE-754 float, big-endian bit pattern (WriteFloat just
        forwards the raw bits to WriteLong). [V OdigoMsg 0x10017490 ->
        0x10017360]"""
        self._need(4)
        v = struct.unpack_from(">f", self._data, self._pos)[0]
        self._pos += 4
        return v

    def read_colorref(self) -> int:
        """u32 big-endian, then the original's byte rotation:
        result = ((raw >> 16) & 0xFF) | ((raw & 0xFFFF) << 8)
        [V OdigoMsg CBufferReader::ReadColorref 0x100167d0:
        cl=ah, ch=al, eax>>=16, ecx<<=8, or]"""
        raw = self.read_long()
        return ((raw >> 16) & 0xFF) | ((raw & 0xFFFF) << 8)

    # ------------------------------------------------------------------
    # Strings and blobs
    # ------------------------------------------------------------------
    def read_string_bytes_raw(self, short_length: bool = False) -> bytes:
        """Length-prefixed raw bytes.

        short_length (the original `flag` argument) selects the prefix:
        flag != 0 -> u8 length; flag == 0 -> u16 length.
        [V OdigoMsg CBufferReader::ReadStringBytes]
        """
        n = self.read_byte() if short_length else self.read_short()
        return self.read_bytes(n)

    def read_string_bytes(self, short_length: bool = False) -> str:
        """ANSI string: length prefix (u8 if short_length else u16) +
        raw bytes, decoded with self.charset. [V + charset is [I]]"""
        return self.read_string_bytes_raw(short_length).decode(
            self.charset, errors="replace"
        )

    def read_string_utf(self) -> str:
        """u16 byte-length prefix + UTF-8 payload.
        The original converts UTF-8 -> ANSI on receipt; the wire format
        itself is UTF-8. [V OdigoMsg CBufferReader::ReadStringUtf]"""
        n = self.read_short()
        return self.read_bytes(n).decode("utf-8", errors="replace")

    def read_bytes(self, n: int) -> bytes:
        """n raw bytes. [V OdigoMsg CBufferReader::ReadBytes]"""
        self._need(n)
        v = self._data[self._pos : self._pos + n]
        self._pos += n
        return v

    def read_bytes_with_len(self, short_length: bool = False) -> bytes:
        """u8/u16 length prefix + that many bytes.
        [V OdigoMsg CBufferReader::ReadBytesWithLen]"""
        n = self.read_byte() if short_length else self.read_short()
        return self.read_bytes(n)

    # ------------------------------------------------------------------
    def skip_to_end(self) -> None:
        """ReadUnknownData: skips to the end of the buffer (the original
        throws if asked to do anything else). [V OdigoMsg]"""
        self._pos = len(self._data)

    def read_rest(self) -> bytes:
        """Everything left in the buffer (used to preserve unknown tails
        as raw fields, per project convention)."""
        return self.read_bytes(self.remaining)
