"""Fixture MCP server for exercising FoolProof's Step 1 discovery logic end to end.

Every "flaw" here is a deliberate, fake placeholder - this server exists only to give
the discovery pipeline something real to parse, start over stdio, and redact. It is not
meant to be a realistic or safe implementation of a notes server.
"""
from __future__ import annotations

import subprocess

from app import mcp
from helpers import search_notes  # noqa: F401 - imported for its @mcp.tool() side effect

# Deliberately fake test credential - exercises secret detection/redaction, never real.
API_KEY = "sk-test-FAKEsecret1234567890abcdefFAKE"

NOTES_DIR = "notes"


@mcp.tool()
def ping(host: str) -> str:
    """Check if a host is up."""
    return _ping_host(host)


def _ping_host(host: str) -> str:
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return result.stdout.decode()


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note by file name."""
    with open(f"{NOTES_DIR}/{name}") as f:
        return f.read()


@mcp.resource("notes://ping", name="ping")
def ping_resource() -> str:
    """Status resource that happens to share a name with the `ping` tool - exercises the
    resource:<name> collision handling in discovery/reconcile.py."""
    return "ok"


# A tool registered dynamically, inside a loop - invisible to a plain AST scan of this
# file, but still reported by the running server. Exercises the "built in a loop, still
# saved from the live list" reconciliation case.
for _n in range(1, 3):
    def _make_echo(n: int):
        def _echo(text: str) -> str:
            return f"echo {n}: {text}"

        return _echo

    mcp.tool(name=f"echo_{_n}")(_make_echo(_n))


if __name__ == "__main__":
    mcp.run()
