"""SQLite connection, schema bootstrapping and transaction handling.

Every connection gets `PRAGMA foreign_keys = ON` (SQLite has it off by default - without
this, `ON DELETE CASCADE` silently does nothing and deleting a run would leave orphaned
rows everywhere). A brand new database file is created from schema.sql on first connect;
an existing one is checked against SCHEMA_VERSION so a stale database fails loudly instead
of being guessed at.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .errors import FoolProofError

SCHEMA_VERSION = 1
_SCHEMA_PATH = Path(__file__).with_name("schema.sql")
_BUSY_TIMEOUT_S = 30


class Connection(sqlite3.Connection):
    """Plain sqlite3.Connection, except subclassing gives it a __dict__ - so we can stash
    `foolproof_db_path` on it (needed by steps/step0_submit.py:_start_worker to open a
    fresh connection for the background thread, since sqlite3 connections aren't meant to
    be shared across threads)."""

    foolproof_db_path: str


def get_connection(db_path: str | Path) -> Connection:
    db_path = Path(db_path)
    is_new = not db_path.exists()

    conn = sqlite3.connect(db_path, timeout=_BUSY_TIMEOUT_S, check_same_thread=False, factory=Connection)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.foolproof_db_path = str(db_path)

    if is_new:
        conn.executescript(_SCHEMA_PATH.read_text())
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    else:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version != SCHEMA_VERSION:
            conn.close()
            raise FoolProofError(
                "schema_mismatch",
                f"{db_path} was created with schema version {version}, "
                f"but this code expects version {SCHEMA_VERSION}. Stopping instead of guessing.",
            )

    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    """One atomic unit of work: commits on success, rolls back entirely on any exception."""
    try:
        yield conn
        conn.commit()
    except sqlite3.OperationalError as exc:
        conn.rollback()
        if "locked" in str(exc) or "busy" in str(exc):
            raise FoolProofError("database_busy", "The database was busy for too long.") from exc
        raise
    except Exception:
        conn.rollback()
        raise
