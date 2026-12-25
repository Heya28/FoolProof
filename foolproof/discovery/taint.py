"""Bounded interprocedural taint tracing: for each tool input, follow it through same-file
function calls, up to a fixed number of hops, checking each hop against a fixed sink table.

This deliberately does NOT build a whole-codebase call graph - it only resolves calls to
functions defined in the same file, by plain name lookup. That is enough to catch the
common case of a tool handler delegating to a local helper function (the thing a purely
intra-procedural trace would miss), without taking on the much larger problem of general
interprocedural analysis across an arbitrary codebase.

A reach found here is never proof the input is dangerous (a sink might be unreachable at
runtime, or behind a sanitizer we don't recognize), and finding nothing is never proof the
input is safe (the walk is bounded and pattern-based, not exhaustive). Both directions of
uncertainty are intentional - Step 1's job is to flag candidates for testing, not to judge.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

from .source_scan import FileScan, ToolDef

MAX_HOPS = 3

# (module path, attribute) -> sink category
_SINKS: dict[tuple[str, str], str] = {
    ("subprocess", "run"): "shell",
    ("subprocess", "call"): "shell",
    ("subprocess", "Popen"): "shell",
    ("subprocess", "check_output"): "shell",
    ("os", "system"): "shell",
    ("os", "popen"): "shell",
    ("os", "execvp"): "shell",
    ("sqlite3", "connect"): "database",
    ("requests", "get"): "network",
    ("requests", "post"): "network",
    ("requests", "request"): "network",
    ("httpx", "get"): "network",
    ("httpx", "post"): "network",
    ("urllib.request", "urlopen"): "network",
    ("socket", "socket"): "network",
}

_BUILTIN_SINKS = {"open": "file"}
_METHOD_SINKS = {"execute": "database", "executescript": "database"}
_SANITIZER_METHODS = {"quote": "shlex.quote", "abspath": "os.path.abspath", "realpath": "os.path.realpath"}


@dataclass
class ReachEntry:
    param: str
    call: str
    file: str
    line: int
    possible_sanitizers: list[str] = field(default_factory=list)


def trace_reaches(tool_def: ToolDef, file_scan: FileScan) -> dict[str, list[ReachEntry]]:
    """Returns {param_name: [ReachEntry, ...]} for every input field of this tool."""
    if tool_def.func is None:
        return {}

    results: dict[str, list[ReachEntry]] = {}
    for param in tool_def.input_schema.get("properties", {}):
        tainted = {param}
        if tool_def.style == "low_level":
            tainted |= _dict_access_aliases(tool_def.func, param)
        found = _walk_function(tool_def.func, tainted, file_scan, hops_left=MAX_HOPS, seen_funcs=set())
        for reach in found:
            reach.param = param
        results[param] = found

    return results


def _dict_access_aliases(func: ast.AST, field_name: str) -> set[str]:
    """For `host = arguments["host"]` or `host = arguments.get("host")` (the low-level
    dispatcher's usual way of reading a tool's input), `host` is tainted too."""
    aliases = set()
    for node in ast.walk(func):
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target = node.targets[0]
        if isinstance(target, ast.Name) and (
            _is_dict_subscript(node.value, field_name) or _is_dict_get(node.value, field_name)
        ):
            aliases.add(target.id)
    return aliases


def _is_dict_subscript(node: ast.expr, field_name: str) -> bool:
    return isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == field_name


def _is_dict_get(node: ast.expr, field_name: str) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and bool(node.args)
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value == field_name
    )


def _walk_function(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    tainted: set[str],
    file_scan: FileScan,
    hops_left: int,
    seen_funcs: set[str],
) -> list[ReachEntry]:
    reaches: list[ReachEntry] = []
    tainted = set(tainted)
    sanitized_on: dict[str, list[str]] = {}

    for node in ast.walk(func):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if _expr_uses_tainted(node.value, tainted):
                target_name = node.targets[0].id
                tainted.add(target_name)
                sanitizer = _sanitizer_in(node.value)
                if sanitizer:
                    sanitized_on.setdefault(target_name, []).append(sanitizer)

        if not isinstance(node, ast.Call) or not _expr_uses_tainted(node, tainted):
            continue

        sink_name = _sink_name(node)
        if sink_name:
            arg_name = _tainted_arg_name(node, tainted)
            possible_sanitizers = sanitized_on.get(arg_name, []) if arg_name else []
            reaches.append(
                ReachEntry(
                    param="",
                    call=sink_name,
                    file=file_scan.path,
                    line=node.lineno,
                    possible_sanitizers=possible_sanitizers,
                )
            )
            continue

        if hops_left <= 0:
            continue

        callee_name = node.func.id if isinstance(node.func, ast.Name) else None
        if not callee_name or callee_name in seen_funcs:
            continue
        callee = file_scan.functions_by_name.get(callee_name)
        if not callee:
            continue

        passed_params = _tainted_param_names_at_call(node, callee, tainted)
        if not passed_params:
            continue

        reaches.extend(
            _walk_function(callee, passed_params, file_scan, hops_left - 1, seen_funcs | {callee_name})
        )

    return reaches


def _expr_uses_tainted(node: ast.AST, tainted: set[str]) -> bool:
    return any(isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(node))


def _sanitizer_in(node: ast.AST) -> str | None:
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _SANITIZER_METHODS:
            return _SANITIZER_METHODS[n.func.attr]
    return None


def _sink_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name) and func.id in _BUILTIN_SINKS:
        return func.id
    if isinstance(func, ast.Attribute):
        module_path = _dotted_name(func.value)
        if module_path and (module_path, func.attr) in _SINKS:
            return f"{module_path}.{func.attr}"
        if func.attr in _METHOD_SINKS:
            return f"<object>.{func.attr}"
    return None


def _dotted_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _tainted_arg_name(node: ast.Call, tainted: set[str]) -> str | None:
    for arg in node.args:
        if isinstance(arg, ast.Name) and arg.id in tainted:
            return arg.id
    return None


def _tainted_param_names_at_call(call: ast.Call, callee, tainted: set[str]) -> set[str]:
    passed = set()
    for i, arg in enumerate(call.args):
        if isinstance(arg, ast.Name) and arg.id in tainted and i < len(callee.args.args):
            passed.add(callee.args.args[i].arg)
    for kw in call.keywords:
        if isinstance(kw.value, ast.Name) and kw.value.id in tainted and kw.arg:
            passed.add(kw.arg)
    return passed
