"""Exceptions. Everything this package raises derives from OdigoError."""


class OdigoError(Exception):
    """Base class."""


class DecodeError(OdigoError):
    """A message buffer is malformed (short read, bad header, bad zlib)."""


class FramingError(OdigoError):
    """The transport framing around a message is malformed."""
