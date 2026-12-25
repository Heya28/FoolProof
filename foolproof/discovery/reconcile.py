"""Reconciles the static AST scan with what the running server actually reports over the
MCP protocol, producing the final list of `tools` rows (one per tool/resource/prompt,
plus one per source file).

This is the spec's "compare the two lists" step - the static scan alone can be wrong in
both directions (a decorated function that's never actually registered, or a tool built
dynamically in a loop that the static scan can't see at all), so neither list is trusted
on its own.
"""
from __future__ import annotations

from dataclasses import asdict

from .source_scan import StaticSurface, ToolDef, function_source
from .taint import trace_reaches

_KINDS = ("tool", "resource", "prompt")


def merge(static_surface: StaticSurface, live_surface: dict, start_file: str) -> list[dict]:
    rows: list[dict] = []

    for kind in _KINDS:
        live_items = {item["name"]: item for item in live_surface.get(f"{kind}s", [])}
        static_by_name = _dedupe_static_defs(static_surface.tool_defs, kind)

        for name in sorted(set(static_by_name) | set(live_items)):
            stored_name = _storage_name(kind, name, static_surface)
            static_def = static_by_name.get(name)
            live_item = live_items.get(name)
            rows.append(_build_row(kind, stored_name, static_def, live_item, static_surface, start_file))

    for file_scan in static_surface.files:
        rows.append(_file_row(file_scan))

    return rows


def _dedupe_static_defs(tool_defs: list[ToolDef], kind: str) -> dict[str, ToolDef]:
    """Two tools sharing a name: keep the first found, note the rest in its description."""
    by_name: dict[str, ToolDef] = {}
    for tool_def in tool_defs:
        if tool_def.kind != kind:
            continue
        if tool_def.name not in by_name:
            by_name[tool_def.name] = tool_def
            continue
        kept = by_name[tool_def.name]
        note = f"duplicate definition also found at {tool_def.file}:{tool_def.line}, ignored"
        kept.description = f"{kept.description}. ({note})" if kept.description else note
    return by_name


def _storage_name(kind: str, name: str, static_surface: StaticSurface) -> str:
    """A resource/prompt whose name collides with a tool of a different kind is stored as
    'resource:<name>' / 'prompt:<name>' so the two rows never collide on (server, name)."""
    if kind == "tool":
        return name
    collides_with_tool = any(d.kind == "tool" and d.name == name for d in static_surface.tool_defs)
    return f"{kind}:{name}" if collides_with_tool else name


def _build_row(kind, stored_name, static_def, live_item, static_surface, start_file) -> dict:
    if static_def and live_item:
        row = _row_from_static(static_def, stored_name, listed=1)
        row["description"] = live_item.get("description") or row["description"]
        if live_item.get("input_schema"):
            row["input_schema"] = live_item["input_schema"]
    elif static_def and not live_item:
        # defined in the code, but the running server doesn't actually expose it
        row = _row_from_static(static_def, stored_name, listed=0)
    else:
        # reported live but invisible to the static scan - e.g. built inside a loop
        row = {
            "kind": kind,
            "name": stored_name,
            "description": live_item.get("description"),
            "input_schema": live_item.get("input_schema") or {},
            "source": None,
            "redacted": None,
            "listed": 1,
            "file": start_file,
            "line": None,
            "reaches": [],
            "secrets": [],
        }

    if static_def and static_def.func:
        file_scan = static_surface.file_scan_for(static_def.file)
        if file_scan:
            row["source"] = function_source(file_scan, static_def.func)
            row["reaches"] = _flatten_reaches(trace_reaches(static_def, file_scan))

    return row


def _flatten_reaches(reaches_by_param: dict) -> list[dict]:
    return [asdict(r) for entries in reaches_by_param.values() for r in entries]


def _row_from_static(static_def: ToolDef, stored_name: str, listed: int) -> dict:
    return {
        "kind": static_def.kind,
        "name": stored_name,
        "description": static_def.description,
        "input_schema": static_def.input_schema,
        "source": None,  # filled in by _build_row once the owning file_scan is known
        "redacted": None,
        "listed": listed,
        "file": static_def.file,
        "line": static_def.line,
        "reaches": [],
        "secrets": [],
    }


def _file_row(file_scan) -> dict:
    """Carries the file's full text in `source` (not just tool-sized snippets) - this is
    the only row that will ever see a secret sitting in module-level code, outside any
    tool/resource/prompt function body (e.g. a hard-coded API key assigned at import
    time). step1_discover.py redacts every row's `source` generically, so populating it
    here is what makes top-level secrets actually get caught."""
    description = f"skipped: {file_scan.skipped_reason}" if file_scan.skipped_reason else None
    return {
        "kind": "file",
        "name": file_scan.path,
        "description": description,
        "input_schema": {},
        "source": file_scan.source_text or None,
        "redacted": None,
        "listed": 1,
        "file": file_scan.path,
        "line": 1,
        "reaches": [],
        "secrets": [],
    }
