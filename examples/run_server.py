"""Example: run a receive-only Odigo server and print every request.

Usage: python3 examples/run_server.py [port]
"""

import sys

from odigo_server import OdigoServer
from odigo_server import opcodes


def on_message(msg, conn):
    peer = conn.sock.getpeername()
    print(f"[{peer}] opcode={msg.header.opcode} "
          f"({opcodes.request_name(msg.header.opcode)})")
    for k, v in vars(msg).items():
        if k in ("header", "raw_body"):
            continue
        print(f"    {k} = {v!r}")


def on_error(exc, conn):
    print(f"decode error: {exc}")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5190
    print(f"Odigo receive-only server on 0.0.0.0:{port}")
    OdigoServer(("0.0.0.0", port), on_message, on_error).serve_forever()
