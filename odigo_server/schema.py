"""A tiny field language, and the interpreter that decodes it.

Every Odigo message is a flat list of fields in wire order, so each one is
described by one string instead of one class, which `decode_fields` reads and
`encode_fields` writes:

    "user_id:u64 brand_id:u16 ids:[u64] note:str8"

Field types
    u8 u16 u32 u64 boolean f32 colorref   fixed-size integers etc.
    str8 str16 utf blob8 blob16           length-prefixed (u8 or u16)
    rest                                  everything that is left
    [T]   [T]8                            list: u16 count (or u8 count) + items
    {Name}                                a struct from STRUCTS, inline
    {Name}/16  {Name}/8                   a struct inside a length-prefixed block
    other names                           hooks in CUSTOM (a few special cases)

The token `?` means "the fields after this exist only if bytes remain".
Clients of different versions append optional tails, and the peer's version
is not known while decoding, so tails are read in wire order while data is
left. Whatever a block does not use is kept as `<name>_unparsed`.
"""

import struct
from typing import Callable

from .reader import DEFAULT_CHARSET, Reader

STRUCTS: dict[str, str] = {}
CUSTOM: dict[str, Callable[[Reader, dict], object]] = {}

_PRIMITIVES = {
    "u8": Reader.u8, "u16": Reader.u16, "u32": Reader.u32, "u64": Reader.u64,
    "boolean": Reader.boolean, "f32": Reader.f32, "colorref": Reader.colorref,
    "str8": Reader.str8, "str16": Reader.str16, "utf": Reader.utf,
    "blob8": Reader.blob8, "blob16": Reader.blob16, "rest": Reader.rest,
}


def decode_fields(spec: str, r: Reader, out: dict) -> None:
    """Read the fields of `spec` from `r` into the dict `out`."""
    for token in spec.split():
        if token == "?":
            if not r.remaining:
                return
            continue
        name, _, type_ = token.partition(":")
        out[name] = _read(type_, r, out, name)


def _read(type_: str, r: Reader, fields: dict, name: str):
    if type_ in _PRIMITIVES:
        return _PRIMITIVES[type_](r)
    if type_.startswith("["):
        item, _, count_type = type_[1:].partition("]")
        count = _read("u" + (count_type or "16"), r, fields, name)
        return [_read(item, r, fields, name) for _ in range(count)]
    if type_.startswith("{"):
        struct_name, _, size = type_[1:].partition("}")
        return _read_struct(struct_name, size, r, fields, name)
    return CUSTOM[type_](r, fields)


def _read_struct(struct_name: str, size: str, r: Reader, fields: dict, name: str):
    out: dict = {}
    if not size:
        decode_fields(STRUCTS[struct_name], r, out)
        return out
    block = r.sub(_read("u" + size[1:], r, fields, name))
    decode_fields(STRUCTS[struct_name], block, out)
    if block.remaining:
        fields[name + "_unparsed"] = block.rest()
    return out


# ---- the other direction: values -> bytes (used for server replies) ------
_FIXED = {"u8": ">B", "u16": ">H", "u32": ">I", "u64": ">Q", "boolean": ">?", "colorref": ">I"}


def encode_fields(spec: str, values: dict, charset: str = DEFAULT_CHARSET) -> bytes:
    """Write `values` in the order of `spec`. A missing value is zero / empty.
    Only what replies need: fixed-size types, length-prefixed strings,
    lists and inline structs ({Name}/incl16: a struct led by its own total size)."""
    return b"".join(_write(token.partition(":")[2], values.get(token.partition(":")[0]), charset)
                    for token in spec.split())


def _write(type_: str, value, charset: str) -> bytes:
    if type_ in _FIXED:
        return struct.pack(_FIXED[type_], value or 0)
    if type_.startswith("["):  # [T] = u16 count, [T]8 = u8 count, then the items
        item, _, count_type = type_[1:].partition("]")
        items = value or []
        return (struct.pack(">B" if count_type else ">H", len(items))
                + b"".join(_write(item, v, charset) for v in items))
    if type_.startswith("{"):  # a struct from STRUCTS, given as a dict
        name, _, size = type_[1:].partition("}")
        body = encode_fields(STRUCTS[name].partition("?")[0], value or {}, charset)  # version-gated tails are left out
        if size:  # /16: a u16 length of the body; /incl16: the length counts itself too
            return struct.pack(">H", len(body) + (size == "/incl16") * 2) + body
        return body
    data = value or b""  # str8 / str16 / utf / blob8 / blob16: a length, then the bytes
    if isinstance(data, str):
        data = data.encode("utf-8" if type_ == "utf" else charset)
    return struct.pack(">H" if type_.endswith("16") or type_ == "utf" else ">B", len(data)) + data
