"""Read and patch the Odigo client's ``Config\\pen`` file.

The client takes its server address and ports from ``Config\\pen``
(OdigoShared.dll builds the path ``<install dir>\\Config\\pen``; keys such as
``Network.OdigoRTServer`` are read through CConfigurationManager).
[V OdigoShared string "\\\\pen"; key reads at OdigoNet 0x10003ef9-0x10003fd9]

File format [V, round-trips byte for byte on the shipped file]::

    u16 LE   entry count
    repeat:  u8 key_len,   base64(key)
             u8 value_len, base64(value)

How the client picks its server [V OdigoNet CTcpNetConnection::Create
0x10003ec0]:

  1. Resolve ``Network.OdigoRTServer`` (``fet.odigo.com``) with
     inet_addr / gethostbyname.
  2. If that fails (the domain no longer resolves), use
     ``Network.OdigoRTServerIp`` (``216.33.42.72``), a dead address today.
  3. Connect to ``Network.OdigoPort`` (2562, persistent TCP) or, in HTTP
     tunnel mode, ``Network.OdigoTcpPort`` (80).

Pointing the client at a local server therefore means changing the host
keys. ``redirect`` does that and keeps a ``pen.bak`` copy.

Usage::

    python -m odigo_server.clientconfig "C:\\Program Files (x86)\\Odigo\\Config\\pen" show
    python -m odigo_server.clientconfig "C:\\Program Files (x86)\\Odigo\\Config\\pen" redirect 127.0.0.1
    python -m odigo_server.clientconfig "C:\\Program Files (x86)\\Odigo\\Config\\pen" restore
"""

from __future__ import annotations

import argparse
import base64
import shutil
import sys
from pathlib import Path

#: Keys that decide where the client connects. [V see module docstring]
HOST_KEYS = (
    "Network.OdigoRTServer",
    "Network.OdigoRTServerIp",
    "Network.OdigoRTServerAlt",
    "Network.OdigoRTServerAltIp",
)
PORT_KEYS = ("Network.OdigoPort", "Network.OdigoTcpPort")


def parse(data: bytes) -> list[tuple[str, bytes]]:
    """Bytes of a pen file -> list of (key, raw value bytes).

    Values are returned decoded from base64 but not interpreted (a few
    shipped values are binary).
    """
    if len(data) < 2:
        raise ValueError("pen file too short")
    count = int.from_bytes(data[:2], "little")
    pos = 2
    entries: list[tuple[str, bytes]] = []
    for _ in range(count):
        klen = data[pos]
        key = base64.b64decode(data[pos + 1 : pos + 1 + klen]).decode("latin-1")
        pos += 1 + klen
        vlen = data[pos]
        value = base64.b64decode(data[pos + 1 : pos + 1 + vlen])
        pos += 1 + vlen
        entries.append((key, value))
    if pos != len(data):
        raise ValueError(f"{len(data) - pos} trailing bytes after {count} entries")
    return entries


def serialize(entries: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(len(entries).to_bytes(2, "little"))
    for key, value in entries:
        k = base64.b64encode(key.encode("latin-1"))
        v = base64.b64encode(value)
        if len(k) > 255 or len(v) > 255:
            raise ValueError(f"entry too long for the length byte: {key}")
        out += bytes([len(k)]) + k + bytes([len(v)]) + v
    return bytes(out)


def set_values(entries: list[tuple[str, bytes]], changes: dict[str, str]):
    """Replace values of existing keys; unknown keys are an error."""
    present = {k for k, _ in entries}
    missing = set(changes) - present
    if missing:
        raise KeyError(f"keys not in pen file: {sorted(missing)}")
    return [
        (k, changes[k].encode("latin-1") if k in changes else v)
        for k, v in entries
    ]


def redirect(entries, host: str, port: int | None = None, tcp_port: int | None = None):
    """Point every server key at ``host`` (and optionally the ports)."""
    changes = {k: host for k in HOST_KEYS}
    if port is not None:
        changes["Network.OdigoPort"] = str(port)
    if tcp_port is not None:
        changes["Network.OdigoTcpPort"] = str(tcp_port)
    return set_values(entries, changes)


def _show(entries) -> None:
    wanted = HOST_KEYS + PORT_KEYS
    for k, v in entries:
        if k in wanted:
            print(f"{k} = {v.decode('latin-1')}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m odigo_server.clientconfig",
                                 description=__doc__.split("\n")[0])
    ap.add_argument("pen", type=Path, help="path to <Odigo>\\Config\\pen")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="print the server address keys")
    r = sub.add_parser("redirect", help="point the client at HOST (backs up pen)")
    r.add_argument("host")
    r.add_argument("--port", type=int, help="Network.OdigoPort (default: leave 2562)")
    r.add_argument("--tcp-port", type=int, help="Network.OdigoTcpPort (default: leave 80)")
    sub.add_parser("restore", help="restore pen from pen.bak")
    args = ap.parse_args(argv)

    backup = args.pen.with_name(args.pen.name + ".bak")
    if args.cmd == "restore":
        shutil.copyfile(backup, args.pen)
        print(f"restored {args.pen} from {backup}")
        return 0
    entries = parse(args.pen.read_bytes())
    if args.cmd == "show":
        _show(entries)
        return 0
    if not backup.exists():
        shutil.copyfile(args.pen, backup)
        print(f"backup written: {backup}")
    patched = redirect(entries, args.host, args.port, args.tcp_port)
    args.pen.write_bytes(serialize(patched))
    print("patched; the client reads this file at start-up, so restart Odigo")
    _show(patched)
    return 0


if __name__ == "__main__":
    sys.exit(main())
