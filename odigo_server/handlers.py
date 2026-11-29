"""What the server does with each request: one method per message name.

`Handlers` is the `on_message` callback of `OdigoServer`. A request without a
`on_<Name>` method is passed to `fallback` (e.g. a printer) and not answered.
"""

import time

from . import responses
from .store import Store

STATUS_OK, STATUS_REFUSED = 1, 2  # login: only 1 is known; other codes go raw to the UI [V]


class Handlers:
    def __init__(self, store: Store, fallback=None) -> None:
        self.store, self.fallback = store, fallback

    def __call__(self, message, conn) -> None:
        if self.fallback:
            self.fallback(message, conn)
        method = getattr(self, "on_" + message.name, None)
        if method:
            fields = method(message, conn)
            if fields is not None:
                conn.reply(message, **fields)

    def on_Registration(self, m, conn) -> dict:
        user_id = self.store.add_user(m.password, m.demographics["first_name"],
                                      m.demographics["last_name"])
        return dict(status=responses.STATUS_OK, registration_id=user_id, user_id=user_id)

    def on_Login(self, m, conn) -> dict:
        if not self.store.check_password(m.user_id, m.password):
            return dict(status=STATUS_REFUSED)
        conn.user_id = m.user_id
        return dict(status=STATUS_OK, server_time=int(time.time()), registration_id=m.user_id)

    def on_KeepAlive(self, m, conn) -> dict:
        return {}

    def on_Logout(self, m, conn) -> None:
        conn.user_id = None
