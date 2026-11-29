"""Point the Odigo client at your own server by patching its ``Config\\pen``.

The client reads its server from ``<Odigo>\\Config\\pen`` [V OdigoNet
CTcpNetConnection::Create 0x10003ec0]: it resolves ``Network.OdigoRTServer``
(shipped as fet.odigo.com, which no longer exists) and, if that fails, uses
``Network.OdigoRTServerIp`` (216.33.42.72, also dead). It then connects to
``Network.OdigoPort`` (2562) or ``Network.OdigoTcpPort`` (80). So an
unmodified client never reaches a local server.

File format [V, round-trips the shipped file byte for byte]: u16 LE entry
count, then per entry u8 length + base64(key), u8 length + base64(value).

    python -m odigo_server.clientconfig PEN show
    python -m odigo_server.clientconfig PEN redirect 127.0.0.1
    python -m odigo_server.clientconfig PEN restore
"""

import argparse
import base64
import shutil
from pathlib import Path

HOST_KEYS = ("Network.OdigoRTServer", "Network.OdigoRTServerIp",
             "Network.OdigoRTServerAlt", "Network.OdigoRTServerAltIp")
PORT_KEYS = ("Network.OdigoPort", "Network.OdigoTcpPort")


def parse(data: bytes) -> list[tuple[str, bytes]]:
    count, pos, entries = int.from_bytes(data[:2], "little"), 2, []
    for _ in range(count):
        items = []
        for _ in range(2):  # key, then value
            size = data[pos]
            items.append(base64.b64decode(data[pos + 1 : pos + 1 + size]))
            pos += 1 + size
        entries.append((items[0].decode("latin-1"), items[1]))
    if pos != len(data):
        raise ValueError(f"{len(data) - pos} unexpected bytes after {count} entries")
    return entries


def serialize(entries: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(len(entries).to_bytes(2, "little"))
    for key, value in entries:
        for item in (key.encode("latin-1"), value):
            encoded = base64.b64encode(item)
            if len(encoded) > 255:
                raise ValueError(f"entry too long: {key}")
            out += bytes([len(encoded)]) + encoded
    return bytes(out)


def redirect(entries, host: str, port: int | None = None, tcp_port: int | None = None):
    """Copy of `entries` with every server key pointing at `host`."""
    changes = {key: host for key in HOST_KEYS}
    if port:
        changes["Network.OdigoPort"] = str(port)
    if tcp_port:
        changes["Network.OdigoTcpPort"] = str(tcp_port)
    missing = set(changes) - {key for key, _ in entries}
    if missing:
        raise KeyError(f"not in the pen file: {sorted(missing)}")
    return [(k, changes[k].encode("latin-1") if k in changes else v) for k, v in entries]


def _show(entries) -> None:
    for key, value in entries:
        if key in HOST_KEYS + PORT_KEYS:
            print(f"{key} = {value.decode('latin-1')}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m odigo_server.clientconfig")
    ap.add_argument("pen", type=Path, help="path to <Odigo>\\Config\\pen")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show")
    cmd = sub.add_parser("redirect")
    cmd.add_argument("host")
    cmd.add_argument("--port", type=int)
    cmd.add_argument("--tcp-port", type=int)
    sub.add_parser("restore", help="put pen.bak back")
    args = ap.parse_args(argv)

    backup = args.pen.with_name(args.pen.name + ".bak")
    if args.cmd == "restore":
        shutil.copyfile(backup, args.pen)
        print(f"restored {args.pen}")
        return 0
    entries = parse(args.pen.read_bytes())
    if args.cmd == "redirect":
        if not backup.exists():
            shutil.copyfile(args.pen, backup)
        entries = redirect(entries, args.host, args.port, args.tcp_port)
        args.pen.write_bytes(serialize(entries))
        print("patched (backup: pen.bak); restart Odigo, it reads the file at start-up")
    _show(entries)
    return 0
