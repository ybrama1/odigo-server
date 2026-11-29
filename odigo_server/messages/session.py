"""Session-family request messages: login, registration, presence,
keepalive and friends with the authenticated base chain.
"""

from __future__ import annotations

from ..buffer_reader import BufferReader
from ..details import CBrowserData, CDemographicDetails
from ..exceptions import MessageDecodingError
from .. import opcodes
from .base import (
    CNwAuthenticatedRequestMessage,
    CNwRequestUpdateMessage,
)


class CNwLoginMessage(CNwAuthenticatedRequestMessage):
    """Opcode 5. [V OdigoMsg CNwLoginMessage::Encode 0x10011cc0]

    Field names from the recovered getters (offsets noted). The two
    booleans after `platform` are CONSTANTS on the wire: the original
    writes literal 1 then literal 0. [V 0x10011e28/0x10011e37]

    Verified version skew: the client's Decode reads two extra u64s and
    one extra u16 that Encode never writes. This decoder follows Encode -
    what the server actually receives.
    """

    opcode = opcodes.LOGIN

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.odigo_version = r.read_short()          # +0x90 [V]
        self.update_num = r.read_long()              # +0x8c [V]
        self.chat_mode = r.read_byte()               # +0x8a [V]
        self.user_mode = r.read_byte()               # +0x89 [V]
        self.intention = r.read_byte()               # +0x88 [V]
        self.language = r.read_short()               # +0x92 [V]
        self.f_60 = r.read_short()                   # [V order, I]
        self.platform = r.read_byte()                # +0x94 [V]
        self.const_true = r.read_boolean()           # [V] literal 1
        self.const_false = r.read_boolean()          # [V] literal 0
        self.behind_firewall = r.read_byte()         # +0x9c [I name]
        self.user_status = r.read_short()            # +0xa0 [I name]
        self.using_non_persistent_tcp = r.read_boolean()  # +0xa4 [V]


class CNwLogoutMessage(CNwRequestUpdateMessage):
    """Opcode 6. No fields beyond the update base (class size 0x70).
    [V class descriptor]"""

    opcode = opcodes.LOGOUT


class CNwDemographicsChangeMessage(CNwAuthenticatedRequestMessage):
    """Opcode 15. Carries full demographics.
    [V OdigoMsg CNwDemographicsChangeMessage::Encode ->
    CDemographicDetails::Encode 0x1001ced0 with flag=1]"""

    opcode = opcodes.DEMOGRAPHICS_UPDATE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.demographics = CDemographicDetails.decode(r)  # [V]


class CNwRegistrationMessage(CNwDemographicsChangeMessage):
    """Opcode 7. Demographics plus an RSA-encrypted tail.

    The tail is built by OdigoSec (RsaKey) from the DefenseData fields
    and written as raw bytes. [V OdigoMsg CNwRegistrationMessage::Encode;
    RSA path in OdigoNetProt 0x1000179d] The server library keeps it raw:
    no key material ships with the client binary analysis.
    """

    opcode = opcodes.REGISTRATION

    def _decode_body(self, r: BufferReader) -> None:
        # Skip DemographicsChange's own decode: the RSA tail after the
        # demographics is NOT length-prefixed, so the version-gated
        # demographics tail and the RSA block share an inferred boundary.
        # Strategy: try the full (3.0-client) demographics layout; if the
        # bytes do not fit, roll back to the mandatory prefix and leave
        # everything else raw. [I boundary]
        CNwAuthenticatedRequestMessage._decode_body(self, r)
        tail_start = r.position
        try:
            self.demographics = CDemographicDetails.decode(r)
            self.demographics_full_tail = True
        except MessageDecodingError:
            r.seek(tail_start)
            self.demographics = CDemographicDetails.decode_mandatory(r)
            self.demographics_full_tail = False
        self.rsa_tail = r.read_rest()  # RSA-encrypted DefenseData [V]


class CNwReconnectMessage(CNwAuthenticatedRequestMessage):
    """Opcode 37. [V OdigoMsg CNwReconnectMessage::Encode 0x100130c0;
    names from recovered setters]"""

    opcode = opcodes.RECONNECT

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.using_non_persistent_tcp = r.read_boolean()  # +0x88 [V]
        self.tcp_p2p_port = r.read_short()                # +0x8c [V]
        self.odigo_version = r.read_short()               # +0x8e [V]
        self.const_false = r.read_boolean()  # Encode writes literal 0 [V]


class CNwUserDetailsSyncMessage(CNwAuthenticatedRequestMessage):
    """Opcode 30. No fields beyond the authenticated base.
    [V OdigoMsg CNwUserDetailsSyncMessage::Encode 0x10010010]"""

    opcode = opcodes.USER_DETAILS_SYNC


class CNwKeepAliveMessage(CNwRequestUpdateMessage):
    """Opcode 27. Three u32 fields; semantics not recoverable (no
    surviving getters). [V OdigoMsg CNwKeepAliveMessage::Encode]"""

    opcode = opcodes.KEEP_ALIVE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_70 = r.read_long()  # [V order]
        self.f_74 = r.read_long()  # [V order]
        self.f_78 = r.read_long()  # [V order]


class CNwUserAwayMessage(CNwRequestUpdateMessage):
    """Opcode 23. [V OdigoMsg CNwUserAwayMessage::Encode 0x1000fcb0]"""

    opcode = opcodes.USER_AWAY

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.away = r.read_boolean()  # +0x70 [V order, I name]


class CNwPositionUpdateMessage(CNwRequestUpdateMessage):
    """Opcode 8. One byte + embedded CBrowserData.
    [V OdigoMsg CNwPositionUpdateMessage::Encode 0x10006ba0]"""

    opcode = opcodes.POSITION_UPDATE

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_70 = r.read_byte()                 # [V order]
        self.browser_data = CBrowserData.decode(r)  # [V]


class CNwAuthRequestMessage(CNwRequestUpdateMessage):
    """Opcode 36. [V OdigoMsg CNwAuthRequestMessage::Encode]"""

    opcode = opcodes.AUTH_REQUEST

    def _decode_body(self, r: BufferReader) -> None:
        super()._decode_body(r)
        self.f_78 = r.read_long_long()      # [V order]
        self.f_80 = r.read_long_long()      # [V order]
        self.odigo_version = r.read_short()  # +0x70 getter [I name]
        self.f_b1 = r.read_byte()           # [V order]
