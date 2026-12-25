"""Shapes for the JSON text columns written by Steps 0 and 1.

These are plain TypedDicts, not a validation layer - the DB stores JSON text either way.
Their only job is to give every module the same vocabulary for these shapes instead of
re-deriving them from the spec's examples each time.
"""
from __future__ import annotations

from typing import Any, TypedDict


class Settings(TypedDict, total=False):
    provider: str
    start_command: str | None
    sample_inputs: dict[str, dict[str, Any]]
    call_timeout_s: int
    ai_timeout_s: int
    max_tests: int
    model: str | None


DEFAULT_SETTINGS: Settings = {
    "provider": "dashscope",
    "start_command": None,
    "sample_inputs": {},
    "call_timeout_s": 10,
    "ai_timeout_s": 60,
    "max_tests": 500,
    "model": "qwen3.8-flash",
}


class Launch(TypedDict):
    command: list[str]
    transport: str  # always "stdio" in v1
    env_names: list[str]


class ReachEntry(TypedDict):
    param: str
    call: str
    file: str
    line: int
    possible_sanitizers: list[str]


class SecretEntry(TypedDict):
    line: int
    kind: str
