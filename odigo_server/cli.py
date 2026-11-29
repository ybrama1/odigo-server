"""Command line entry point: ``python -m odigo_server``.

Listens on the ports the original client uses by default and prints every
decoded request plus connection-level log lines, so a client that connects
but sends something undecodable is visible.

Default ports [V Config\\pen keys read at OdigoNet 0x10003f08/0x1000431e]:
  2562  Network.OdigoPort     persistent TCP transport
    80  Network.OdigoTcpPort  HTTP tunnel transport (ports below 1024 need
                              root on Linux/macOS)
"""

from __future__ import annotations

import argparse
import logging
import sys
import threading

from . import opcodes
from .receiver import OdigoServer

DEFAULT_PORTS = (2562, 80)


def print_message(msg, conn) -> None:
    print(f"[{conn.peer}] opcode={msg.header.opcode} "
          f"({opcodes.request_name(msg.header.opcode)})")
    for k, v in vars(msg).items():
        if k in ("header", "raw_body"):
            continue
        print(f"    {k} = {v!r}")
    sys.stdout.flush()


def print_error(exc, conn) -> None:
    print(f"[{conn.peer}] decode error: {exc}")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m odigo_server",
                                 description="Receive-only Odigo 3.0 server.")
    ap.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    ap.add_argument("--port", type=int, action="append",
                    help="port to listen on, repeatable (default: 2562 and 80)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="also log every raw frame as hex")
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )
    servers = []
    for port in args.port or DEFAULT_PORTS:
        try:
            servers.append(OdigoServer((args.host, port), print_message, print_error))
        except OSError as exc:
            print(f"cannot listen on {args.host}:{port}: {exc}", file=sys.stderr)
    if not servers:
        print("no port could be opened; nothing to do", file=sys.stderr)
        return 1
    for s in servers:
        host, port = s.server_address
        print(f"listening on {host}:{port}")
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("waiting for the Odigo client (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    for s in servers:
        s.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
