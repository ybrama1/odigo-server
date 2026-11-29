"""Exception hierarchy for the Odigo 3.0 server protocol library.

Mirrors the exception types found in OdigoMsg.dll:
  - CNwMessageDecodingException  -> MessageDecodingError
  - CNwMessageEncodingException  -> MessageEncodingError
FramingError is our own addition for the HTTP-tunnel transport layer
(OdigoNet.dll raises CSocketException there instead).
"""


class OdigoError(Exception):
    """Base class for every error raised by this package."""


class MessageDecodingError(OdigoError):
    """A received buffer could not be decoded.

    Mirror of OdigoMsg!CNwMessageDecodingException: every bounds check in
    the original CBufferReader throws this type, so every bounds check in
    BufferReader raises this type. [V OdigoMsg 0x100172e0 et al.]
    """


class MessageEncodingError(OdigoError):
    """Raised by test fixtures / encoders when a value cannot be encoded.

    Mirror of OdigoMsg!CNwMessageEncodingException.
    """


class FramingError(OdigoError):
    """The HTTP tunnel framing around a message was malformed."""
