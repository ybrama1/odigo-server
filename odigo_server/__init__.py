"""odigo_server - a receive-only Python implementation of the Odigo 3.0
(2001) server-side protocol.

Reverse-engineered from the original client binaries (OdigoMsg.dll,
OdigoNetProt.dll, OdigoNet.dll, OdigoZ.dll). Every wire layout in this
package follows the original client Encode functions - the wire truth
for the client->server direction - and each field is marked [V] verified
or [I] inferred in the source. See docs/PROTOCOL.md for the full
evidence trail and docs/ARCHITECTURE.md for the package design.

Scope (by design): parse requests arriving on a socket and build request
objects from them. No responses are ever sent.
"""

from .buffer_reader import BufferReader
from .exceptions import (
    FramingError,
    MessageDecodingError,
    MessageEncodingError,
    OdigoError,
)
from .header import HEADER_SIZE, MessageHeader
from .receiver import (
    FragmentReassembler,
    OdigoConnection,
    OdigoServer,
    decode_wire_message,
    read_http_request,
    read_persistent_frame,
)
from .registry import decode_message

__version__ = "0.1.0"

__all__ = [
    "BufferReader",
    "FramingError",
    "MessageDecodingError",
    "MessageEncodingError",
    "OdigoError",
    "HEADER_SIZE",
    "MessageHeader",
    "FragmentReassembler",
    "OdigoConnection",
    "OdigoServer",
    "decode_wire_message",
    "decode_message",
    "read_http_request",
    "read_persistent_frame",
    "__version__",
]
