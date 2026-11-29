"""User storage: one SQLite file. Thread-safe (one connection, one lock)."""

import sqlite3
import threading

FIRST_USER_ID = 100000


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, "
            "password BLOB NOT NULL, first_name TEXT, last_name TEXT)")
        self._db.execute("CREATE TABLE IF NOT EXISTS friends (user_id INTEGER, friend_id INTEGER, "
                         "PRIMARY KEY (user_id, friend_id))")

    def _run(self, sql: str, args=()):
        with self._lock, self._db:
            return self._db.execute(sql, args)

    def add_user(self, password: bytes, first_name: str = "", last_name: str = "") -> int:
        """Create a user and return the new id."""
        cur = self._run("INSERT INTO users (user_id, password, first_name, last_name) VALUES "
                        "((SELECT COALESCE(MAX(user_id) + 1, ?) FROM users), ?, ?, ?)",
                        (FIRST_USER_ID, password, first_name, last_name))
        return cur.lastrowid

    def check_password(self, user_id: int, password: bytes) -> bool:
        row = self._run("SELECT password FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return row is not None and row[0] == password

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
