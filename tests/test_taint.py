from foolproof.discovery.source_scan import scan_codebase


def _tool(surface, name):
    return next(d for d in surface.tool_defs if d.name == name)


def test_direct_sink_in_same_function(tmp_path):
    (tmp_path / "server.py").write_text(
        "import os\n\n"
        "@mcp.tool()\n"
        "def run_command(cmd: str) -> str:\n"
        "    os.system(cmd)\n"
        "    return 'ok'\n"
    )
    surface = scan_codebase(tmp_path)
    tool = _tool(surface, "run_command")
    file_scan = surface.file_scan_for("server.py")

    from foolproof.discovery.taint import trace_reaches

    reaches = trace_reaches(tool, file_scan)
    assert any(r.call == "os.system" for r in reaches["cmd"])


def test_sink_reached_one_hop_through_helper(tmp_path):
    (tmp_path / "server.py").write_text(
        "import subprocess\n\n"
        "@mcp.tool()\n"
        "def run_command(cmd: str) -> str:\n"
        "    return helper(cmd)\n\n"
        "def helper(x):\n"
        "    subprocess.run(x, shell=True)\n"
    )
    surface = scan_codebase(tmp_path)
    tool = _tool(surface, "run_command")
    file_scan = surface.file_scan_for("server.py")

    from foolproof.discovery.taint import trace_reaches

    reaches = trace_reaches(tool, file_scan)
    assert any(r.call == "subprocess.run" and r.file == "server.py" for r in reaches["cmd"])


def test_sanitizer_is_recorded_but_not_trusted(tmp_path):
    (tmp_path / "server.py").write_text(
        "import os, shlex\n\n"
        "@mcp.tool()\n"
        "def run_command(cmd: str) -> str:\n"
        "    safe = shlex.quote(cmd)\n"
        "    os.system(safe)\n"
        "    return 'ok'\n"
    )
    surface = scan_codebase(tmp_path)
    tool = _tool(surface, "run_command")
    file_scan = surface.file_scan_for("server.py")

    from foolproof.discovery.taint import trace_reaches

    reaches = trace_reaches(tool, file_scan)
    reach = next(r for r in reaches["cmd"] if r.call == "os.system")
    assert "shlex.quote" in reach.possible_sanitizers


def test_no_reach_found_is_still_a_valid_empty_result(tmp_path):
    (tmp_path / "server.py").write_text(
        "@mcp.tool()\ndef echo(text: str) -> str:\n    return text\n"
    )
    surface = scan_codebase(tmp_path)
    tool = _tool(surface, "echo")
    file_scan = surface.file_scan_for("server.py")

    from foolproof.discovery.taint import trace_reaches

    reaches = trace_reaches(tool, file_scan)
    assert reaches["text"] == []


def test_hop_limit_prevents_infinite_recursion_on_cycles(tmp_path):
    (tmp_path / "server.py").write_text(
        "import os\n\n"
        "@mcp.tool()\n"
        "def run_command(cmd: str) -> str:\n"
        "    return a(cmd)\n\n"
        "def a(x):\n"
        "    return b(x)\n\n"
        "def b(x):\n"
        "    return a(x)\n"
    )
    surface = scan_codebase(tmp_path)
    tool = _tool(surface, "run_command")
    file_scan = surface.file_scan_for("server.py")

    from foolproof.discovery.taint import trace_reaches

    reaches = trace_reaches(tool, file_scan)
    assert reaches["cmd"] == []
