"""A scripted client session against a running server: register, log in,
send a text message to the built-in bot and print its reply.

Run the server first (`python -m odigo_server -v`), then, from the
repository root:  python -m examples.demo_session
"""

import socket
import struct

from tests.test_decode import instant
from tests.test_handlers import login, registration
from tests.wire import message, persistent_frame
from odigo_server import bot


def read_message(stream):
    """The next message from the server -> (opcode, body)."""
    _, _, length = struct.unpack(">BHH", stream.read(5))
    answer = stream.read(length)
    return struct.unpack(">H", answer[:2])[0], answer[11:]


def call(sock, stream, buffer):
    sock.sendall(persistent_frame(buffer))
    return read_message(stream)


def main():
    sock = socket.create_connection(("127.0.0.1", 2562), timeout=5)
    stream = sock.makefile("rb")

    _, body = call(sock, stream, registration(b"pw"))
    user_id = struct.unpack(">QQB", body[4:])[1]
    print(f"registered, server gave us user id {user_id}")

    call(sock, stream, login(user_id, b"pw"))
    print("logged in")

    print('to Odigo Bot: "hi bot"')
    call(sock, stream, message(41, instant(text="hi bot", target=bot.BOT_ID), msg_id=5))
    _, body = read_message(stream)
    from tests.test_decode import decode
    print(f'from Odigo Bot: "{decode(41, body).text}"')
    sock.close()


if __name__ == "__main__":
    main()
