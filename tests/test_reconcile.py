from foolproof.discovery.reconcile import merge
from foolproof.discovery.source_scan import scan_codebase


def _live(tools=None, resources=None, prompts=None):
    return {"tools": tools or [], "resources": resources or [], "prompts": prompts or []}


def test_matched_tool_is_listed(tmp_path):
    (tmp_path / "server.py").write_text("@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n")
    surface = scan_codebase(tmp_path)
    live = _live(tools=[{"name": "ping", "description": "Check a host", "input_schema": None}])

    rows = merge(surface, live, "server.py")
    ping_row = next(r for r in rows if r["kind"] == "tool" and r["name"] == "ping")
    assert ping_row["listed"] == 1
    assert ping_row["file"] == "server.py"


def test_hidden_tool_not_reported_live_gets_listed_zero(tmp_path):
    (tmp_path / "server.py").write_text(
        "@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n\n"
        "@mcp.tool()\ndef secret_admin(x: str) -> str:\n    return x\n"
    )
    surface = scan_codebase(tmp_path)
    live = _live(tools=[{"name": "ping", "description": None, "input_schema": None}])

    rows = merge(surface, live, "server.py")
    hidden_row = next(r for r in rows if r["name"] == "secret_admin")
    assert hidden_row["listed"] == 0


def test_loop_created_tool_only_seen_live_is_still_saved(tmp_path):
    (tmp_path / "server.py").write_text("x = 1\n")  # no static tools at all
    surface = scan_codebase(tmp_path)
    live = _live(tools=[{"name": "echo_1", "description": "dynamic", "input_schema": {"type": "object"}}])

    rows = merge(surface, live, "server.py")
    echo_row = next(r for r in rows if r["name"] == "echo_1")
    assert echo_row["listed"] == 1
    assert echo_row["file"] == "server.py"
    assert echo_row["line"] is None


def test_name_collision_between_tool_and_resource_is_namespaced(tmp_path):
    (tmp_path / "server.py").write_text(
        "@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n\n"
        "@mcp.resource('notes://ping', name='ping')\ndef ping_resource():\n    return 'ok'\n"
    )
    surface = scan_codebase(tmp_path)
    live = _live(
        tools=[{"name": "ping", "description": None, "input_schema": None}],
        resources=[{"name": "ping", "description": None, "input_schema": None}],
    )

    rows = merge(surface, live, "server.py")
    names = {(r["kind"], r["name"]) for r in rows}
    assert ("tool", "ping") in names
    assert ("resource", "resource:ping") in names


def test_duplicate_tool_name_keeps_one_and_notes_the_other(tmp_path):
    (tmp_path / "server.py").write_text(
        "@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n\n"
        "@mcp.tool(name='ping')\ndef ping2(host: str) -> str:\n    return host\n"
    )
    surface = scan_codebase(tmp_path)
    live = _live(tools=[{"name": "ping", "description": None, "input_schema": None}])

    rows = merge(surface, live, "server.py")
    ping_rows = [r for r in rows if r["kind"] == "tool" and r["name"] == "ping"]
    assert len(ping_rows) == 1
    assert "duplicate definition" in ping_rows[0]["description"]


def test_every_file_gets_a_file_row(tmp_path):
    (tmp_path / "server.py").write_text("@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n")
    (tmp_path / "helpers.py").write_text("def unused():\n    pass\n")
    surface = scan_codebase(tmp_path)

    rows = merge(surface, _live(tools=[{"name": "ping", "description": None, "input_schema": None}]), "server.py")
    file_rows = {r["name"] for r in rows if r["kind"] == "file"}
    assert file_rows == {"server.py", "helpers.py"}


def test_file_row_carries_full_source_so_module_level_secrets_can_be_redacted(tmp_path):
    (tmp_path / "server.py").write_text(
        "API_KEY = 'sk-test-FAKEsecret1234567890'\n\n"
        "@mcp.tool()\ndef ping(host: str) -> str:\n    return host\n"
    )
    surface = scan_codebase(tmp_path)

    rows = merge(surface, _live(tools=[{"name": "ping", "description": None, "input_schema": None}]), "server.py")
    file_row = next(r for r in rows if r["kind"] == "file" and r["name"] == "server.py")
    assert "API_KEY" in file_row["source"]
