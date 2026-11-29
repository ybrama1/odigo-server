"""What the server does with each request: one method per message name.

`Handlers` is the `on_message` callback of `OdigoServer`. A request without an
`on_<Name>` method is passed to `fallback` (e.g. a printer) and not answered.
"""

import hashlib
import logging
import time

from . import bot, responses
from .store import Store

log = logging.getLogger(__name__)
STATUS_OK, STATUS_REFUSED = 1, 3  # Login status: 1 ok, 2 = "already logged in" dialog [V Odigo.exe 0x4329d5], 3 = next branch (assumed bad password) [I]
CRUD_CREATE, CRUD_DELETE = 0, 1   # [V CNwCrudFriendMessage::m_kACTION_*]


# The 19 bytes the client puts in front of the password: "%c%c%c%c%c%c%cr v%c%c%c%c%c%c%c%c" [V 0x1006a024]
HASH_PREFIX = bytes.fromhex("43551278fec53b12") + b"r v" + bytes.fromhex("f1f3059086acd3cc")


def login_hash(password: bytes, key_blob: bytes) -> bytes:
    """What the client sends instead of the password at login [V engine 0x1003acb0]:
    MD5(prefix + password + the first 4 bytes of our key, inverted), with every byte
    after the prefix XORed with 0x52. Reproduces the real client's hash [V from its log]."""
    tail = password + bytes(~b & 0xFF for b in key_blob[:4])
    return hashlib.md5(HASH_PREFIX + bytes(b ^ 0x52 for b in tail)).digest()


class Handlers:
    def __init__(self, store: Store, fallback=None) -> None:
        self.store, self.fallback = store, fallback
        self.key = store.server_key()
        store.ensure_user(bot.BOT_ID, bot.BOT_NAME)
        self.online: dict[int, object] = {}  # user_id -> Connection, across all ports

    def __call__(self, message, conn) -> None:
        if self.fallback:
            self.fallback(message, conn)
        method = getattr(self, "on_" + message.name.partition(":")[0], None)
        if method:
            fields = method(message, conn)
            if fields is not None:
                conn.reply(message, **fields)

    # -- accounts ---------------------------------------------------------
    def on_AuthRequest(self, m, conn) -> dict:
        return dict(challenge_type=m.f_b1, key=self.key.public_blob())

    def on_Registration(self, m, conn) -> dict:
        password = m.password
        try:  # the client sends `01 80 | block` encrypted with our key; the secret's meaning is [I]
            password = self.key.decrypt(password[2:])
            log.debug("registration secret: %r", password)
        except ValueError:
            log.debug("registration password is not encrypted with our key")
        user_id = self.store.add_user(password, m.demographics["first_name"],
                                      m.demographics["last_name"])
        return dict(status=STATUS_OK, registration_id=user_id, user_id=user_id)

    def on_Login(self, m, conn) -> dict:
        if not self._password_ok(m.user_id, m.password):
            return dict(status=STATUS_REFUSED)
        self._sign_in(m.user_id, conn)
        return dict(status=STATUS_OK, server_time=int(time.time()), registration_id=m.user_id)

    def on_Reconnect(self, m, conn) -> dict | None:
        """The client opens a new connection and signs in with Reconnect instead of Login."""
        if self._password_ok(m.user_id, m.password):
            self._sign_in(m.user_id, conn)
            return dict(extra=0)

    def on_PluginsVerification(self, m, conn) -> dict:
        return {}

    def on_GetNewFriendsDetails(self, m, conn) -> dict:
        return {}

    def on_GetBrandAdsParams(self, m, conn) -> dict:
        return {}

    def _sign_in(self, user_id: int, conn) -> None:
        conn.user_id = user_id
        self.online[user_id] = conn
        self._announce(user_id, online=True)

    def _is_online(self, user_id: int) -> bool:
        return user_id in self.online or user_id == bot.BOT_ID

    def _password_ok(self, user_id: int, password: bytes) -> bool:
        """The real client sends `01 10` + login_hash. Its password is the registration
        secret without the leading "R" [I: 'RtestPass' was registered, 'testPass' hashed].
        Anything else is compared with the stored secret as it is."""
        if user_id == bot.BOT_ID:
            return False  # nobody logs in as the bot
        if password[:2] == b"\x01\x10" and len(password) == 18:
            row = self.store.get_password(user_id)
            return row is not None and password[2:] == login_hash(
                row.removeprefix(b"R"), self.key.public_blob())
        return self.store.check_password(user_id, password)

    def on_Logout(self, m, conn) -> None:
        self.disconnect(conn)

    def disconnect(self, conn) -> None:
        """Logout or lost connection: the user goes offline and friends are told."""
        user_id, conn.user_id = conn.user_id, None
        if self.online.get(user_id) is conn:
            del self.online[user_id]
            self._announce(user_id, online=False)

    def on_KeepAlive(self, m, conn) -> dict:
        # f_70 is the last offline message the client has; older ones can go
        first, last = self.store.offline_range(m.user_id, m.f_70)
        return dict(first_offline=first, last_offline=last)

    # -- friends and presence ---------------------------------------------
    def on_FriendList(self, m, conn) -> dict:
        self.store.set_friends(m.user_id, m.friend_ids)
        users = [dict(user_id=f, status=int(self._is_online(f))) for f in m.friend_ids]
        return dict(server_time=int(time.time()), users=users)

    def on_CheckBuddies(self, m, conn) -> dict:
        return dict(sequence=m.f_b1, notifications=[self._note(m.buddy_id)])

    def on_CrudFriend(self, m, conn) -> dict:
        if m.action == CRUD_CREATE:
            self.store.add_friend(m.user_id, m.friend_id)
        elif m.action == CRUD_DELETE:
            self.store.remove_friend(m.user_id, m.friend_id)
        return dict(notification=self._note(m.friend_id))

    def _note(self, user_id: int) -> dict:
        return responses.notification(user_id, online=self._is_online(user_id))

    def _announce(self, user_id: int, online: bool) -> None:
        """Push `user_id`'s new state to every online user who has them as a friend."""
        note = responses.notification(user_id, online)
        for watcher in self.store.watchers(user_id):
            if watcher in self.online:
                self.online[watcher].push(
                    lambda msg_id: responses.push_friends(msg_id, [note]))

    # -- user details -----------------------------------------------------
    def on_GetUser(self, m, conn) -> dict:
        user = self.store.get_user(m.target_user_id)
        if not user:
            return dict(_empty=True)
        return dict(user_id=m.target_user_id, nickname=user[0] or str(m.target_user_id),
                    online=self._is_online(m.target_user_id))

    def on_GetUserNetDetails(self, m, conn) -> dict:
        """How to reach a user. We send no address, so clients have to go through us [I]."""
        return dict(online=self._is_online(m.user_id))

    # -- messaging --------------------------------------------------------
    def on_InstantMessage(self, m, conn) -> None:
        """Every instant-message kind (text, chat request, add-friend...) is
        passed on as it came. The sender is ACKed once the recipient is reached."""
        if m.target_user_id == bot.BOT_ID:
            return self._bot_listens(m, conn)
        target = self.online.get(m.target_user_id)
        if target:
            target.push(lambda msg_id: responses.relay(m, msg_id))
            conn.ack(m)

    def _bot_listens(self, m, conn) -> None:
        """ACK anything sent to the bot; answer a plain text message with `bot.answer`."""
        conn.ack(m)
        if m.name == "InstantMessage:Instant":
            sender = dict(user_id=bot.BOT_ID, nickname=bot.BOT_NAME)
            conn.push(lambda msg_id: responses.text_message(
                msg_id, sender, conn.user_id, bot.answer(m.text)))

    def on_SendOffline(self, m, conn) -> None:
        self.store.add_offline(m.target_user_id, m.timestamp, m.message_blob)
        conn.ack(m)

    def on_GetOffline(self, m, conn) -> dict:
        """The stored message, or an empty one so the client stops asking [I]."""
        sending_time, blob = self.store.get_offline(m.user_id, m.f_70) or (0, b"")
        return dict(offline_sequence=m.f_70, sending_time=sending_time, message=blob)

    # -- search and status ------------------------------------------------
    def on_ChatPartnersQuery(self, m, conn) -> dict:
        """Chat-partner search. What the query fields filter on is unknown [I], so every
        other user (up to 20) is returned, online users flagged (bit 1 of web_flags [I])."""
        found, _ = self.store.search()
        return dict(users=[dict(user_id=uid, nickname=first or str(uid),
                                web_flags=2 * self._is_online(uid))
                           for uid, first, _ in found if uid != m.user_id])

    def on_SpecialSearch(self, m, conn) -> dict:
        """Search users by first name (str_70), last name (str_74), nickname (str_78) [V getters]."""
        found, more = self.store.search(m.str_70, m.str_74, m.str_78, exact=m.f_84,
                                        start=m.start_from_record)
        users = [dict(user_id=uid, nickname=first or str(uid), first_name=first, last_name=last)
                 for uid, first, last in found]
        return dict(has_more=more, users=users)

    def on_ChatModeUpdate(self, m, conn) -> None:
        """Mood/status change. The client has no response class for it [V], so no answer."""
