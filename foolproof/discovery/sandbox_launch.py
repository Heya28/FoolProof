"""Resolves how to start the target server, builds its Docker sandbox, and asks the
running server over the MCP protocol what it exposes.
"""
from __future__ import annotations

import ast
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from ..errors import FoolProofError
from ..sandbox.docker_runner import build_image, docker_run_command


def resolve_start_command(code_dir: str | Path, settings: dict) -> list[str]:
    if settings.get("start_command"):
        return settings["start_command"].split()

    code_dir = Path(code_dir)
    candidates = []
    for path in sorted(code_dir.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        if _has_main_run_guard(tree):
            candidates.append(path.relative_to(code_dir))

    if len(candidates) != 1:
        raise FoolProofError(
            "start_command_needed",
            f"Could not work out how to start this server - found {len(candidates)} "
            "possible entry points. Please provide start_command.",
        )
    return ["python", str(candidates[0])]


def _has_main_run_guard(tree: ast.Module) -> bool:
    return any(
        isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "__name__"
        for node in ast.walk(tree)
    )


def start_server(code_dir: str, command: list[str], env: dict[str, str], image_tag: str) -> list[str]:
    build_image(code_dir, image_tag)
    return docker_run_command(image_tag, command, env)


def _tool_schema(tool) -> dict | None:
    """The MCP SDK's own attribute for a tool's JSON schema has gone by both
    `inputSchema` (wire-protocol camelCase) and `input_schema` (newer snake_case) across
    SDK versions - accept either rather than pinning to one."""
    return getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None)


async def _list_surface_async(run_command: list[str], timeout_s: int) -> dict:
    server_params = StdioServerParameters(command=run_command[0], args=run_command[1:])
    with anyio.fail_after(timeout_s):
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                resources = await session.list_resources()
                prompts = await session.list_prompts()

    return {
        "tools": [
            {"name": t.name, "description": t.description, "input_schema": _tool_schema(t)}
            for t in tools.tools
        ],
        "resources": [
            {"name": r.name, "description": r.description, "input_schema": None}
            for r in resources.resources
        ],
        "prompts": [
            {"name": p.name, "description": p.description, "input_schema": None}
            for p in prompts.prompts
        ],
    }


def list_server_surface(run_command: list[str], timeout_s: int = 15) -> dict:
    try:
        surface = anyio.run(_list_surface_async, run_command, timeout_s)
    except TimeoutError as exc:
        raise FoolProofError("server_did_not_start", "The server did not respond in time.") from exc
    except Exception as exc:  # the MCP handshake itself failed
        raise FoolProofError("server_did_not_start", f"Could not connect to the server: {exc}") from exc

    if not surface["tools"] and not surface["resources"] and not surface["prompts"]:
        raise FoolProofError("nothing_to_test", "The server exposes no tools, resources or prompts.")

    return surface
