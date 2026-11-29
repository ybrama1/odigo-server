"""Test-only encoder, written from the wire spec rather than from the decoder."""

import struct
import zlib


def u8(v): return struct.pack(">B", v)
def u16(v): return struct.pack(">H", v)
def u32(v): return struct.pack(">I", v)
def u64(v): return struct.pack(">Q", v)
def flag(v): return b"\x01" if v else b"\x00"
def blob8(b): return u8(len(b)) + b
def blob16(b): return u16(len(b)) + b
def str8(s): return blob8(s.encode("cp1255"))
def str16(s): return blob16(s.encode("cp1255"))
def utf(s): return blob16(s.encode("utf-8"))


def header(opcode, msg_id=1, type_=0x43, seq=0, total=0, compressed=False):
    return struct.pack(">HBIHH", opcode | (0x8000 if compressed else 0), type_, msg_id, seq, total)


def message(opcode, body=b"", compress=False, **kw):
    """A full message buffer: header + (optionally zlib-compressed) body."""
    return header(opcode, compressed=compress, **kw) + (zlib.compress(body) if compress else body)


def persistent_frame(buffer):
    return b"\x4f" + u16(1) + u16(len(buffer)) + buffer


def http_post(buffer):
    head = ("POST http://localhost:80 HTTP/1.0\r\nAccept: application/octet-stream\n"
            f"Content-length: {len(buffer)}\n\n")
    return head.encode() + buffer


REQUEST = u64(123456) + u16(7)
UPDATE = REQUEST + u64(42)
AUTH = UPDATE + u64(0xAAAA) + u64(0xBBBB) + blob8(b"s3cret")
