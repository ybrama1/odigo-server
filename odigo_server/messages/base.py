"""Base classes of the Odigo message hierarchy.

The class tree mirrors the original C++ hierarchy in OdigoMsg.dll
(verified through the classCNw* descriptors and each class's Encode):

    CNwMessage                       (header only)
    +-- CNwRequestMessage            + user_id u64, brand_id u16
    |   +-- CNwRequestUpdateMessage  + update_id u64
    |   |   +-- CNwAuthenticatedRequestMessage  + auth fields + password
    |   +-- (several leaf requests inherit straight from RequestMessage)
    +-- CNwResponseMessage           + response_to_id u32
    |   +-- CNwAckMessage            + ack byte, target_user_id u64
    |   +-- CNwNackMessage           + nack byte, reason str, target u64
    +-- CNwBaseInstantMessage        (see instant.py)

Decoding order always follows the original ENCODE order: for the
client->server direction the client's Encode function is the wire truth.
(The client's own Decode functions carry version skew and are NOT a
reliable description of what a server receives - see docs/PROTOCOL.md.)

Each _decode_body() reads exactly the fields its C++ Encode writes, after
calling the base class first, exactly like the original Encode chain.
"""

from __future__ import annotations

from ..buffer_reader import BufferReader
from ..header import MessageHeader


class CNwMessage:
    """Header carrier. [V OdigoMsg CNwMessage, class size 0x58]"""

    opcode: int | None = None

    def __init__(self) -> None:
        self.header: MessageHeader | None = None
        self.raw_body: bytes = b""
        # Bytes left in the body after all known fields were decoded.
        # Project rule: unknown bytes are kept, never dropped.
        self.trailing_raw: bytes = b""

    @classmethod
    def from_body(
        cls, header: MessageHeader, body: bytes, charset: str = "cp1255"
    ) -> "CNwMessage":
        msg = cls()
        msg.header = header
        msg.raw_body = body
        reader = BufferReader(body, charset)
        msg._decode_body(reader)
        msg.trailing_raw = reader.read_rest()
        return msg

    # overridden down the chain; every override MUST call super() first
    # so fields are consumed in wire order.
    def _decode_body(self, r: BufferReader) -> None:
        pass

    @property
    def name(self) -> str:
        return type(self).__name__

    def __repr__(self) -> str:
        fields = {
            k: v for k, v in vars(self).items() if not k.startswith("_")
        }
        return f"<{self.name} {fields}>"


class CNwRequestMessage(CNwMessage):
    """+ user_id (u64 BE, high dword = sign extension of the u32 id) and
    brand_id (u16). [V OdigoMsg CNwRequestMessage::Encode 0x1002c740]

    NOTE (verified skew): the client's Decode reads only a u32 here;
    Encode writes the full u64. Encode is the wire truth for receiving.
    """

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.user_id = r.read_long_long()   # [V] u64 on the wire
        self.brand_id = r.read_short()      # [V]


class CNwRequestUpdateMessage(CNwRequestMessage):
    """+ update_id u64. [V OdigoMsg CNwRequestUpdateMessage::Encode 0x1002cc40]"""

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.update_id = r.read_long_long()  # object offset +0x68 [V]


class CNwAuthenticatedRequestMessage(CNwRequestUpdateMessage):
    """+ two u64 auth fields, password length byte, password bytes.

    [V OdigoMsg CNwAuthenticatedRequestMessage::Encode 0x1002ad90]
    Encode order: WriteLongLong(+0x80), WriteLongLong(+0x78),
    WriteByte(password length), WriteBytes(password).

    The semantic names of the two u64 fields are not recoverable from the
    binary's exports (no getters), so they keep their object offsets.
    [I] By position in the login flow, auth_field_78 is very likely the
    authenticated user id.
    """

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.auth_field_80 = r.read_long_long()  # [V offset, I name]
        self.auth_field_78 = r.read_long_long()  # [V offset, I name]
        pwd_len = r.read_byte()                  # [V]
        self.password = r.read_bytes(pwd_len)    # [V] raw bytes

    @property
    def password_text(self) -> str:
        return self.password.decode("cp1255", errors="replace")


class CNwResponseMessage(CNwMessage):
    """+ response_to_id u32. [V OdigoMsg CNwResponseMessage::Encode
    0x1002d1b0 / ::Decode 0x1002d2f0 - these two agree]"""

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.response_to_id = r.read_int()  # object offset +0x58 [V]


class CNwAckMessage(CNwResponseMessage):
    """ACK. Selected by header type byte == 2, never by the opcode.
    [V OdigoNetProt 0x10002611]

    Wire (client Encode, 0x1002a9a0): u8 status, u64 target_user_id.
    Verified skew: the client's own Decode (0x1002ab00) reads only a u32
    target; Encode writes u8 + u64, and Encode is what a server receives.
    """

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.ack_status = r.read_byte()          # [V encode order]
        self.target_user_id = r.read_long_long()  # [V encode order]


class CNwNackMessage(CNwResponseMessage):
    """NACK. Selected by header type byte == 3. [V OdigoNetProt 0x1000263f]

    Wire (client Encode, 0x1002c300): u8, reason (u8-len ANSI string),
    u64 target_user_id. Same Decode-skew caveat as the ACK.
    """

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.nack_status = r.read_byte()                # [V encode order]
        self.reason = r.read_string_bytes(short_length=True)  # [V]
        self.target_user_id = r.read_long_long()        # [V encode order]


class CNwIsAliveMessage(CNwMessage):
    """Opcode 24 (IsAlive): no message class exists in the client; the
    engine references the opcode constant directly and skips it
    (keepalive-style ping). [V OdigoEngineDll 0x100120cf]
    The body, if any, is preserved in trailing_raw."""


class CNwUnknownMessage(CNwMessage):
    """Any opcode without a decoder class (dead table entries, or
    opcodes this build never references). The whole body stays raw."""

    @classmethod
    def from_body(cls, header, body, charset="cp1255"):
        msg = cls()
        msg.header = header
        msg.raw_body = body
        msg.trailing_raw = body
        return msg
