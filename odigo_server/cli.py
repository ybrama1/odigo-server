"""``python -m odigo_server``: listen on the client's default ports and print
every request. Port 2562 is the persistent-TCP transport, 80 the HTTP tunnel
(ports below 1024 need administrator/root)."""

import argparse
import logging
import threading

from . import responses
from .server import OdigoServer

DEFAULT_PORTS = (2562, 80)


def show(message, conn) -> None:
    print(f"[{conn.peer}] {message.name}")
    for key, value in message.fields.items():
        print(f"    {key} = {value!r}")
    if message.unparsed:
        print(f"    unparsed = {message.unparsed!r}")


def show_and_reply(message, conn) -> None:
    show(message, conn)
    conn.next_msg_id += 1
    answer = responses.minimal_reply(message, conn.next_msg_id)
    if answer:
        conn.send(answer)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m odigo_server", description=__doc__)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, action="append",
                    help=f"repeatable (default: {' and '.join(map(str, DEFAULT_PORTS))})")
    ap.add_argument("-v", "--verbose", action="store_true", help="log raw bytes too")
    ap.add_argument("--reply", action="store_true",
                    help="answer Login and Registration with a minimal success reply")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")

    servers = []
    for port in args.port or DEFAULT_PORTS:
        try:
            servers.append(OdigoServer((args.host, port), show_and_reply if args.reply else show,
                                       lambda exc, conn: print(f"[{conn.peer}] error: {exc}")))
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
