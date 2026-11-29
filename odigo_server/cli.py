"""``python -m odigo_server``: run the server on the client's default ports.
Port 2562 is the persistent-TCP transport, 80 the HTTP tunnel (ports below 1024 need administrator/root)."""

import argparse
import logging
import threading
import time

from .handlers import Handlers
from .server import OdigoServer
from .store import Store

DEFAULT_PORTS = (2562, 80)


def show(message, conn) -> None:
    print(f"[{conn.peer}] {message.name}")
    for key, value in message.fields.items():
        print(f"    {key} = {'<hidden>' if key == 'password' else repr(value)}")
    if message.unparsed:
        print(f"    unparsed = {message.unparsed!r}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m odigo_server", description=__doc__)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, action="append",
                    help=f"repeatable (default: {' and '.join(map(str, DEFAULT_PORTS))})")
    ap.add_argument("-v", "--verbose", action="store_true", help="log raw bytes too")
    ap.add_argument("--db", default="odigo.db", help="SQLite file for users (default: odigo.db)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")

    handlers = Handlers(Store(args.db, first_user_id=int(time.time())), show)
    servers = []
    for port in args.port or DEFAULT_PORTS:
        try:
            servers.append(OdigoServer((args.host, port), handlers,
                                       lambda exc, conn: print(f"[{conn.peer}] error: {exc}"),
                                       handlers.disconnect))
        except OSError as exc:
            print(f"cannot listen on {args.host}:{port}: {exc}")
    for server in servers:
        print("listening on %s:%s" % server.server_address)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if not servers:
        return 1
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    return 0
