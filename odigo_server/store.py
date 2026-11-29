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
