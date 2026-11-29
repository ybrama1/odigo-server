"""Header + body -> Message."""

from dataclasses import dataclass, field

from . import header as hdr
from .errors import DecodeError
from .header import Header
from .messages import ACK, INSTANT, INSTANT_KINDS, MESSAGES, NACK
from .reader import DEFAULT_CHARSET, Reader
from .schema import decode_fields

INSTANT_OPCODE = 41


@dataclass
class Message:
    header: Header
    name: str
    fields: dict
    unparsed: bytes = b""  # bytes after the last known field, never dropped
    body: bytes = b""      # the whole decompressed body, for relaying as it came

    def __getattr__(self, key):  # msg.user_id instead of msg.fields["user_id"]
        try:
            return self.fields[key]
        except KeyError:
            raise AttributeError(key) from None


def decode_message(header: Header, body: bytes, charset: str = DEFAULT_CHARSET) -> Message:
    """Decode one decompressed, reassembled body.

    ACK/NACK are picked by the header type byte, opcode 41 by its kind byte,
    anything else by opcode. An opcode we have no layout for keeps its whole
    body in `unparsed`.
    """
    if header.type == hdr.TYPE_ACK:
        name, spec = "Ack", ACK
    elif header.type == hdr.TYPE_NACK:
        name, spec = "Nack", NACK
    elif header.opcode == INSTANT_OPCODE:
        name, spec = "InstantMessage", INSTANT  # renamed below, once the kind is known
    elif header.opcode in MESSAGES:
        name, spec = MESSAGES[header.opcode]
    else:
        return Message(header, f"Unknown({header.opcode})", {}, body, body)

    r = Reader(body, charset)
    fields: dict = {}
    try:
        decode_fields(spec, r, fields)
    except DecodeError as e:
        if spec is not INSTANT or "text" not in fields:  # the head is enough to route and ACK
            raise
        fields["undecoded_tail"] = str(e)
    if spec is INSTANT:
        name += ":" + INSTANT_KINDS.get(fields["kind"], ("Unknown",))[0]
    return Message(header, name, fields, r.rest(), body)
