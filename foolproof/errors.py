"""FoolProofError: every failure carries the stable, machine-readable code from the spec's
edge-case tables, so the API and the worker can report it without guessing.

Known codes, by step:

Step 0 (Submit):
    one_source_needed, invalid_archive, archive_locked, file_too_large, unsafe_archive,
    no_python_code, git_failed, invalid_settings, run_not_found, interrupted

Step 1 (Discover):
    start_command_needed, server_did_not_start, install_failed, nothing_to_test

Step 2 (AI first review):
    ai_reply_invalid, ai_refused, ai_unavailable, ai_key_invalid, code_too_long

Step 3 (Prepare tests):
    kb_empty

Shared / infrastructure:
    database_busy, disk_full, schema_mismatch
"""
from __future__ import annotations

from typing import Any


class FoolProofError(Exception):
    """An error with a stable code and a plain message, per the spec."""

    def __init__(self, code: str, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.extra = extra

    def to_dict(self) -> dict:
        return {"error": self.code, "message": self.message, **self.extra}
