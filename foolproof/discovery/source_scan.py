"""Static discovery of an MCP server's tools, resources and prompts via Python's `ast`
module - walking every .py file, not just the entry point.

Two server styles are recognized, matching the two the spec calls out:

  - FastMCP style: a function decorated directly with @mcp.tool() / @mcp.resource(...) /
    @mcp.prompt(...). The schema comes straight from the function's own signature.

  - Low-level SDK style: an @server.list_tools() handler whose return value is literal
    Tool(name=..., inputSchema=...) construction, paired with an @server.call_tool()
    dispatcher whose `if name == "...":` branches hold each tool's actual code.

This is intentionally a finite, pattern-matched set of idioms, not a general static
analyzer - a tool built some other way is simply not found statically, and gets picked
up (if at all) by the live listing in `sandbox_launch`/`reconcile` instead.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ToolDef:
    kind: str  # "tool" | "resource" | "prompt"
    name: str
    description: str | None
    input_schema: dict
    file: str
    line: int
    func: ast.FunctionDef | ast.AsyncFunctionDef | None
    style: str  # "fastmcp" | "low_level"


@dataclass
class FileScan:
    path: str
    tree: ast.Module | None
    source_text: str = ""
    functions_by_name: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    skipped_reason: str | None = None


@dataclass
class StaticSurface:
    files: list[FileScan]
    tool_defs: list[ToolDef]

    def file_scan_for(self, path: str) -> FileScan | None:
        return next((f for f in self.files if f.path == path), None)


def scan_codebase(code_dir: str | Path) -> StaticSurface:
    code_dir = Path(code_dir)
    files: list[FileScan] = []
    tool_defs: list[ToolDef] = []

    for path in sorted(code_dir.rglob("*.py")):
        rel = str(path.relative_to(code_dir))
        scan = scan_file(path, rel)
        files.append(scan)
        if scan.tree is None:
            continue
        tool_defs.extend(_find_fastmcp_defs(scan))
        tool_defs.extend(_find_low_level_defs(scan))

    return StaticSurface(files=files, tool_defs=tool_defs)


def scan_file(path: Path, rel_path: str) -> FileScan:
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return FileScan(path=rel_path, tree=None, skipped_reason="not_utf8")

    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return FileScan(path=rel_path, tree=None, source_text=text, skipped_reason="syntax_error")

    functions = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    return FileScan(path=rel_path, tree=tree, source_text=text, functions_by_name=functions)


def function_source(file_scan: FileScan, func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """The source text for one function, decorators included, so the stored `source`
    snippet matches what a reader would see in the file."""
    if not file_scan.source_text:
        return None
    start_line = min([func.lineno, *[d.lineno for d in func.decorator_list]])
    end_line = getattr(func, "end_lineno", func.lineno)
    lines = file_scan.source_text.splitlines(keepends=True)
    return "".join(lines[start_line - 1 : end_line])


_FASTMCP_KINDS = {"tool": "tool", "resource": "resource", "prompt": "prompt"}


def _find_fastmcp_defs(scan: FileScan) -> list[ToolDef]:
    defs: list[ToolDef] = []
    for node in ast.walk(scan.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            kind, name_override = _match_fastmcp_decorator(dec)
            if kind is None:
                continue
            defs.append(
                ToolDef(
                    kind=kind,
                    name=name_override or node.name,
                    description=ast.get_docstring(node),
                    input_schema=_schema_from_signature(node),
                    file=scan.path,
                    line=node.lineno,
                    func=node,
                    style="fastmcp",
                )
            )
    return defs


def _match_fastmcp_decorator(dec: ast.expr) -> tuple[str | None, str | None]:
    """(kind, explicit name) for @mcp.tool() / @mcp.tool("name") / @mcp.resource(...) / @mcp.prompt(...).
    The receiver can be any variable name (commonly `mcp`) - only the attribute matters."""
    call = dec if isinstance(dec, ast.Call) else None
    func = call.func if call else dec

    if not isinstance(func, ast.Attribute) or func.attr not in _FASTMCP_KINDS:
        return None, None
    if not isinstance(func.value, ast.Name):
        return None, None

    name_override = None
    if call:
        for arg in call.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                name_override = arg.value
        for kw in call.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                name_override = kw.value.value

    return _FASTMCP_KINDS[func.attr], name_override


_ANNOTATION_TYPES = {"str": "string", "int": "integer", "float": "number", "bool": "boolean"}


def _schema_from_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict:
    properties: dict[str, dict] = {}
    required: list[str] = []
    args = node.args
    defaults_start = len(args.args) - len(args.defaults)

    for i, arg in enumerate(args.args):
        if arg.arg == "self":
            continue
        properties[arg.arg] = {"type": _type_from_annotation(arg.annotation)}
        if i < defaults_start:
            required.append(arg.arg)

    return {"type": "object", "properties": properties, "required": required}


def _type_from_annotation(annotation: ast.expr | None) -> str:
    if isinstance(annotation, ast.Name):
        return _ANNOTATION_TYPES.get(annotation.id, "string")
    return "string"


def _find_low_level_defs(scan: FileScan) -> list[ToolDef]:
    call_tool_func = None
    list_tools_func = None

    for node in ast.walk(scan.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            attr = _decorator_attr(dec)
            if attr == "call_tool":
                call_tool_func = node
            elif attr == "list_tools":
                list_tools_func = node

    if list_tools_func is None:
        return []

    literal_tools = _extract_tool_literals(list_tools_func)
    dispatch_lines = _extract_dispatch_lines(call_tool_func) if call_tool_func else {}

    defs: list[ToolDef] = []
    for name, schema, description in literal_tools:
        line, func = dispatch_lines.get(name, (list_tools_func.lineno, call_tool_func))
        defs.append(
            ToolDef(
                kind="tool",
                name=name,
                description=description,
                input_schema=schema,
                file=scan.path,
                line=line,
                func=func,
                style="low_level",
            )
        )
    return defs


def _decorator_attr(dec: ast.expr) -> str | None:
    func = dec.func if isinstance(dec, ast.Call) else dec
    return func.attr if isinstance(func, ast.Attribute) else None


def _extract_tool_literals(list_tools_func) -> list[tuple[str, dict, str | None]]:
    """Finds `Tool(name=..., inputSchema=..., description=...)` constructions anywhere in
    the handler (typically inside a `return [...]` list)."""
    results = []
    for node in ast.walk(list_tools_func):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Tool"):
            continue
        name = schema = description = None
        for kw in node.keywords:
            if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                name = kw.value.value
            elif kw.arg == "inputSchema":
                try:
                    schema = ast.literal_eval(kw.value)
                except (ValueError, SyntaxError):
                    schema = {}
            elif kw.arg == "description" and isinstance(kw.value, ast.Constant):
                description = kw.value.value
        if name:
            results.append((name, schema or {}, description))
    return results


def _extract_dispatch_lines(call_tool_func) -> dict[str, tuple[int, ast.AST]]:
    """Maps tool name -> (line, call_tool_func) for each `if name == "x":` branch inside
    the @server.call_tool() dispatcher."""
    mapping: dict[str, tuple[int, ast.AST]] = {}
    for node in ast.walk(call_tool_func):
        if not (isinstance(node, ast.If) and _is_name_equality(node.test)):
            continue
        tool_name = _name_equality_value(node.test)
        if tool_name and node.body:
            mapping[tool_name] = (node.body[0].lineno, call_tool_func)
    return mapping


def _is_name_equality(test: ast.expr) -> bool:
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and isinstance(test.left, ast.Name)
        and test.left.id == "name"
    )


def _name_equality_value(test: ast.Compare) -> str | None:
    comparator = test.comparators[0]
    if isinstance(comparator, ast.Constant) and isinstance(comparator.value, str):
        return comparator.value
    return None
