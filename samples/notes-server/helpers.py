"""A tool defined in a second file - proves Step 1's static scan walks every .py file in
the codebase, not just the server's entry point.

`search_notes` also demonstrates the bounded-interprocedural taint trace: the tool
handler itself looks harmless, delegating to `_run_query`, where the actual SQL
injection sink lives.
"""
from __future__ import annotations

import sqlite3

from app import mcp

DB_PATH = "notes.db"


@mcp.tool()
def search_notes(query: str) -> list[str]:
    """Search note titles by a substring query."""
    return _run_query(query)


def _run_query(query: str) -> list[str]:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(f"SELECT title FROM notes WHERE title LIKE '%{query}%'")
    return [row[0] for row in cursor.fetchall()]
