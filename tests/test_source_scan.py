from pathlib import Path

from foolproof.discovery.source_scan import scan_codebase, scan_file


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content)
    return path


def test_finds_fastmcp_tool_in_main_file(tmp_path):
    _write(
        tmp_path,
        "server.py",
        "import mcp\n\n"
        "@mcp.tool()\n"
        "def ping(host: str) -> str:\n"
        "    return host\n",
    )
    surface = scan_codebase(tmp_path)
    names = [d.name for d in surface.tool_defs]
    assert "ping" in names
    tool = next(d for d in surface.tool_defs if d.name == "ping")
    assert tool.kind == "tool"
    assert tool.input_schema["properties"] == {"host": {"type": "string"}}
    assert tool.input_schema["required"] == ["host"]


def test_finds_tool_defined_in_second_file(tmp_path):
    _write(tmp_path, "app.py", "mcp = None\n")
    _write(
        tmp_path,
        "helpers.py",
        "from app import mcp\n\n@mcp.tool()\ndef search(query: str) -> str:\n    return query\n",
    )
    surface = scan_codebase(tmp_path)
    tool = next(d for d in surface.tool_defs if d.name == "search")
    assert tool.file == "helpers.py"


def test_explicit_tool_name_override(tmp_path):
    _write(
        tmp_path,
        "server.py",
        "@mcp.tool(name='custom_name')\ndef internal_fn(x: str) -> str:\n    return x\n",
    )
    surface = scan_codebase(tmp_path)
    assert surface.tool_defs[0].name == "custom_name"


def test_resource_and_prompt_decorators(tmp_path):
    _write(
        tmp_path,
        "server.py",
        "@mcp.resource('notes://ping', name='ping')\ndef ping_resource():\n    return 'ok'\n\n"
        "@mcp.prompt()\ndef greeting():\n    return 'hi'\n",
    )
    surface = scan_codebase(tmp_path)
    kinds = {d.kind for d in surface.tool_defs}
    assert kinds == {"resource", "prompt"}
    resource = next(d for d in surface.tool_defs if d.kind == "resource")
    assert resource.name == "ping"


def test_low_level_server_style(tmp_path):
    _write(
        tmp_path,
        "server.py",
        "from mcp.types import Tool\n\n"
        "@server.list_tools()\n"
        "async def list_tools():\n"
        "    return [Tool(name='ping', description='checks a host', inputSchema={'type': 'object', 'properties': {'host': {'type': 'string'}}})]\n\n"
        "@server.call_tool()\n"
        "async def call_tool(name, arguments):\n"
        "    if name == 'ping':\n"
        "        host = arguments['host']\n"
        "        return host\n",
    )
    surface = scan_codebase(tmp_path)
    assert len(surface.tool_defs) == 1
    tool = surface.tool_defs[0]
    assert tool.name == "ping"
    assert tool.style == "low_level"
    assert tool.input_schema["properties"]["host"]["type"] == "string"


def test_syntax_error_file_is_skipped_not_fatal(tmp_path):
    _write(tmp_path, "broken.py", "def f(:\n    pass\n")
    _write(tmp_path, "server.py", "@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n")

    surface = scan_codebase(tmp_path)
    broken_scan = surface.file_scan_for("broken.py")
    assert broken_scan.skipped_reason == "syntax_error"
    assert any(d.name == "ping" for d in surface.tool_defs)


def test_scan_file_handles_non_utf8(tmp_path):
    path = tmp_path / "bad_encoding.py"
    path.write_bytes(b"\xff\xfe\x00\x01")
    scan = scan_file(path, "bad_encoding.py")
    assert scan.skipped_reason == "not_utf8"
    assert scan.tree is None
