"""Big-endian reader for the Odigo wire primitives (OdigoMsg!CBufferReader).

Every read is bounds-checked and raises DecodeError on a short buffer, as
the original does with CNwMessageDecodingException.
"""

import struct

from .errors import DecodeError

DEFAULT_CHARSET = "cp1255"  # [I] the binary never fixes the ANSI code page


class Reader:
    def __init__(self, data: bytes, charset: str = DEFAULT_CHARSET) -> None:
        self._data = bytes(data)
        self._pos = 0
        self.charset = charset

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def raw(self, n: int) -> bytes:
        if self.remaining < n:
            raise DecodeError(
                f"short buffer: need {n} bytes at offset {self._pos}, "
                f"have {self.remaining}"
            )
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def rest(self) -> bytes:
        return self.raw(self.remaining)

    def _unpack(self, fmt: str):
        return struct.unpack(fmt, self.raw(struct.calcsize(fmt)))[0]

    def u8(self) -> int:
        return self._unpack(">B")

    def u16(self) -> int:
        return self._unpack(">H")

    def u32(self) -> int:
        return self._unpack(">I")

    def u64(self) -> int:
        """High dword first (plain network order)."""
        return self._unpack(">Q")

    def boolean(self) -> bool:
        """One byte, true only for the value 1. [V ReadBoolean]"""
        return self.u8() == 1

    def f32(self) -> float:
        return self._unpack(">f")

    def colorref(self) -> int:
        """u32 with the original's byte rotation. [V ReadColorref 0x100167d0]"""
        raw = self.u32()
        return ((raw >> 16) & 0xFF) | ((raw & 0xFFFF) << 8)

    def blob8(self) -> bytes:
        return self.raw(self.u8())

    def blob16(self) -> bytes:
        return self.raw(self.u16())

    def str8(self) -> str:
        """ANSI string, u8 length prefix."""
        return self.blob8().decode(self.charset, errors="replace")

    def str16(self) -> str:
        """ANSI string, u16 length prefix."""
        return self.blob16().decode(self.charset, errors="replace")

    def utf(self) -> str:
        """UTF-8 string, u16 length prefix. [V ReadStringUtf]"""
        return self.blob16().decode("utf-8", errors="replace")

    def sub(self, length: int) -> "Reader":
        """A reader over the next `length` bytes (length-prefixed blocks)."""
        return Reader(self.raw(length), self.charset)
