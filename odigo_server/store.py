"""User storage: one SQLite file. Thread-safe (one connection, one lock)."""

import os
import sqlite3
import threading

from .keys import ServerKey

FIRST_USER_ID = 100000


class Store:
    def __init__(self, path: str = ":memory:", first_user_id: int = FIRST_USER_ID) -> None:
        # The client keeps every user it ever registered; registering an id it already has
        # fails with E012 [V AddUser 0x1000ac20 refuses an existing id]. So ids must not
        # restart after the database is deleted: the caller passes a floor such as the clock.
        self._first_id = first_user_id
        if path != ":memory:":  # the file holds the server's private key and the users' secrets
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, "
            "password BLOB NOT NULL, first_name TEXT, last_name TEXT)")
        self._db.execute("CREATE TABLE IF NOT EXISTS keys (name TEXT PRIMARY KEY, value TEXT)")
        self._db.execute("CREATE TABLE IF NOT EXISTS offline (user_id INTEGER, seq INTEGER, "
                         "sent_at INTEGER, blob BLOB, PRIMARY KEY (user_id, seq))")
        self._db.execute("CREATE TABLE IF NOT EXISTS friends (user_id INTEGER, friend_id INTEGER, "
                         "PRIMARY KEY (user_id, friend_id))")

    def _run(self, sql: str, args=()) -> list:
        """Run one statement and return its rows, all under the lock."""
        with self._lock, self._db:
            return self._db.execute(sql, args).fetchall()

    def server_key(self) -> ServerKey:
        """The RSA key sent to clients; made on first use and kept with the users."""
        rows = self._run("SELECT value FROM keys WHERE name = 'server'")
        if rows:
            return ServerKey(*map(int, rows[0][0].split()))
        key = ServerKey.generate()
        self._run("INSERT INTO keys VALUES ('server', ?)", (f"{key.n} {key.d}",))
        return key

    def add_user(self, password: bytes, first_name: str = "", last_name: str = "") -> int:
        """Create a user and return the new id."""
        with self._lock, self._db:
            return self._db.execute(
                "INSERT INTO users (user_id, password, first_name, last_name) VALUES "
                "((SELECT MAX(COALESCE(MAX(user_id), 0) + 1, ?) FROM users), ?, ?, ?)",
                (self._first_id, password, first_name, last_name)).lastrowid

    def ensure_user(self, user_id: int, first_name: str) -> None:
        """Make sure a user with this id exists (used for the bot)."""
        self._run("INSERT OR IGNORE INTO users VALUES (?, x'', ?, '')", (user_id, first_name))

    def get_user(self, user_id: int) -> tuple[str, str] | None:
        """(first_name, last_name), or None if there is no such user."""
        rows = self._run("SELECT first_name, last_name FROM users WHERE user_id = ?", (user_id,))
        return tuple(rows[0]) if rows else None

    def search(self, first="", last="", nick="", exact=False, start=0, limit=20):
        """Users matching every non-empty term (case-insensitive; prefix unless `exact`).
        The nickname is the first name [I]. Returns (page of (id, first, last), has_more)."""
        sql, args = "SELECT user_id, first_name, last_name FROM users WHERE 1", []
        for column, term in (("first_name", first), ("last_name", last), ("first_name", nick)):
            if term:
                sql += f" AND lower(substr({column}, 1, ?)) = lower(?)"
                args += [len(term) if not exact else 10**6, term]
        rows = self._run(sql + " ORDER BY user_id LIMIT ? OFFSET ?", (*args, limit + 1, start))
        return [tuple(r) for r in rows[:limit]], len(rows) > limit

    def get_password(self, user_id: int) -> bytes | None:
        rows = self._run("SELECT password FROM users WHERE user_id = ?", (user_id,))
        return rows[0][0] if rows else None

    def set_friends(self, user_id: int, friend_ids: list[int]) -> None:
        """Replace the user's friend list."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM friends WHERE user_id = ?", (user_id,))
            self._db.executemany("INSERT OR IGNORE INTO friends VALUES (?, ?)",
                                 [(user_id, f) for f in friend_ids])

    def add_friend(self, user_id: int, friend_id: int) -> None:
        self._run("INSERT OR IGNORE INTO friends VALUES (?, ?)", (user_id, friend_id))

    def remove_friend(self, user_id: int, friend_id: int) -> None:
        self._run("DELETE FROM friends WHERE user_id = ? AND friend_id = ?", (user_id, friend_id))

    def friends(self, user_id: int) -> list[int]:
        return [r[0] for r in self._run("SELECT friend_id FROM friends WHERE user_id = ?", (user_id,))]

    def watchers(self, user_id: int) -> list[int]:
        """Users who have `user_id` on their friend list."""
        return [r[0] for r in self._run("SELECT user_id FROM friends WHERE friend_id = ?", (user_id,))]

    # -- offline messages: numbered 1, 2, ... per recipient --------------------
    def add_offline(self, user_id: int, sent_at: int, blob: bytes) -> int:
        with self._lock, self._db:
            seq = self._db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM offline WHERE user_id = ?",
                                   (user_id,)).fetchone()[0]
            self._db.execute("INSERT INTO offline VALUES (?, ?, ?, ?)", (user_id, seq, sent_at, blob))
        return seq

    def offline_range(self, user_id: int, delivered_upto: int) -> tuple[int, int]:
        """Forget messages up to `delivered_upto`; return (first, last) still stored, or (0, 0)."""
        self._run("DELETE FROM offline WHERE user_id = ? AND seq <= ?", (user_id, delivered_upto))
        low, high = self._run("SELECT MIN(seq), MAX(seq) FROM offline WHERE user_id = ?", (user_id,))[0]
        return (low or 0, high or 0)

    def get_offline(self, user_id: int, seq: int) -> tuple[int, bytes] | None:
        rows = self._run("SELECT sent_at, blob FROM offline WHERE user_id = ? AND seq = ?", (user_id, seq))
        return tuple(rows[0]) if rows else None
