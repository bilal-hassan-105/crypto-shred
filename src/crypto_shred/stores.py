import sqlite3
from typing import Protocol


class KeyStore(Protocol):
    """Persists one wrapped data key per subject."""

    def get(self, subject_id: str) -> bytes | None: ...

    def put_if_absent(self, subject_id: str, wrapped_key: bytes) -> bytes:
        """Stores the key unless one exists, and returns whichever key is stored."""
        ...

    def delete(self, subject_id: str) -> bool: ...


class SQLiteKeyStore:
    """Stores wrapped keys in SQLite, overwriting deleted rows on disk (secure_delete)."""

    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.execute("PRAGMA secure_delete = ON")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS subject_keys ("
            "subject_id TEXT PRIMARY KEY, wrapped_key BLOB NOT NULL)"
        )

    def get(self, subject_id: str) -> bytes | None:
        row = self._db.execute(
            "SELECT wrapped_key FROM subject_keys WHERE subject_id = ?", (subject_id,)
        ).fetchone()
        return row[0] if row else None

    def put_if_absent(self, subject_id: str, wrapped_key: bytes) -> bytes:
        self._db.execute(
            "INSERT OR IGNORE INTO subject_keys (subject_id, wrapped_key) VALUES (?, ?)",
            (subject_id, wrapped_key),
        )
        return self.get(subject_id)

    def delete(self, subject_id: str) -> bool:
        cursor = self._db.execute("DELETE FROM subject_keys WHERE subject_id = ?", (subject_id,))
        return cursor.rowcount > 0
