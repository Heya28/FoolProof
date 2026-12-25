"""Step 3: compile AI claims and fixed payloads into sandbox-ready test rows."""
from __future__ import annotations

import ast
import json
import secrets
from collections.abc import Callable, Mapping

from ..db import transaction
from ..errors import FoolProofError
from ..models import DEFAULT_SETTINGS


DEFAULT_TOKEN_BYTES = 4
_SUPPORTED_ATTACK_INPUT_TYPES = {"string"}
_UNSUPPORTED_INPUT_TYPES = {"array", "object"}


def prepare(db, run_id: int, *, token_factory: Callable[[], str] | None = None) -> None:
    """Create normal, AI, library, and secret tests without executing user code."""

    run = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise FoolProofError("run_not_found", f"No run with id {run_id}.")

    attacks = db.execute(
        """
        SELECT id, flaw, cwe, payload, title, check_type, check_value, reached_rule
        FROM attacks ORDER BY id
        """
    ).fetchall()
    if not attacks:
        raise FoolProofError("kb_empty", "The attack library is empty; no tests were prepared.")

    settings = {**DEFAULT_SETTINGS, **json.loads(run["settings"])}
    sample_inputs = settings.get("sample_inputs") or {}
    tools = db.execute(
        """
        SELECT id, server, kind, name, description, input_schema, source, secrets, file, line
        FROM tools WHERE run_id = ? ORDER BY id
        """,
        (run_id,),
    ).fetchall()
    claims = db.execute(
        """
        SELECT tool, param, flaw, test_input, reason
        FROM claims WHERE run_id = ? ORDER BY id
        """,
        (run_id,),
    ).fetchall()

    tool_rows = [row for row in tools if row["kind"] == "tool"]
    tools_by_name = {row["name"]: row for row in tool_rows}
    attack_flaws = {row["flaw"] for row in attacks}
    token_factory = token_factory or (lambda: secrets.token_hex(DEFAULT_TOKEN_BYTES))
    used_tokens: set[str] = set()
    planned: list[dict] = []
    seen_ai: set[tuple[str, str, str, str]] = set()
    ai_test_templates: set[tuple[str, str, str, str]] = set()

    def add_test(
        *,
        tool: str,
        param: str | None,
        input_value: str | None,
        flaw: str | None,
        origin: str,
        args: Mapping[str, object],
        skip_reason: str | None = None,
        skip_error: str | None = None,
    ) -> None:
        token = _new_token(token_factory, used_tokens)
        canary = f"CANARY_{token}"
        secret = f"SECRET_{token}"
        planned.append(
            {
                "server": run["server"],
                "tool": tool,
                "param": param,
                "input": _replace_markers(input_value, canary, secret),
                "flaw": flaw,
                "origin": origin,
                "args": _replace_args(args, param, input_value, canary, secret),
                "canary": canary,
                "secret": secret,
                "skip_reason": skip_reason,
                "skip_error": skip_error,
            }
        )

    # Every real tool gets a baseline call, even when it has no parameters.
    normal_args: dict[str, dict] = {}
    for tool in tool_rows:
        args, unsupported = _normal_args(tool, sample_inputs.get(tool["name"], {}))
        normal_args[tool["name"]] = args
        add_test(
            tool=tool["name"],
            param=None,
            input_value=None,
            flaw=None,
            origin="normal",
            args=args,
            skip_reason="unsupported_input" if unsupported else None,
            skip_error=(f"Input {unsupported} is not supported in v1." if unsupported else None),
        )

    # The AI gets one row per unique, testable claim. Unusable claims remain visible
    # through a skipped tests/evidence pair rather than disappearing.
    for claim in claims:
        claim_key = (claim["tool"], claim["param"], claim["flaw"], claim["test_input"])
        if claim_key in seen_ai:
            continue
        seen_ai.add(claim_key)
        tool = tools_by_name.get(claim["tool"])
        if claim["flaw"] == "hardcoded_secret":
            if _find_matching_secret(tools, claim["tool"], claim["param"]) is not None:
                continue
            add_test(
                tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
                flaw=claim["flaw"], origin="ai", args={}, skip_reason="target_not_found",
                skip_error=f"The AI named secret {claim['tool']}.{claim['param']}, but Step 1 found no matching secret.",
            )
            continue

        if tool is None:
            add_test(
                tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
                flaw=claim["flaw"], origin="ai", args={}, skip_reason="target_not_found",
                skip_error=f"The AI named {claim['tool']}.{claim['param']}, which does not exist.",
            )
            continue
        if claim["flaw"] not in attack_flaws:
            add_test(
                tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
                flaw=claim["flaw"], origin="ai", args=normal_args[tool["name"]],
                skip_reason="unknown_flaw", skip_error=f"The flaw {claim['flaw']} is not in attacks.",
            )
            continue

        schema = _schema(tool)
        param_schema = schema.get("properties", {}).get(claim["param"])
        if not isinstance(param_schema, dict):
            add_test(
                tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
                flaw=claim["flaw"], origin="ai", args=normal_args[tool["name"]],
                skip_reason="target_not_found", skip_error=f"The parameter {claim['param']} does not exist.",
            )
            continue
        if param_schema.get("type") in _UNSUPPORTED_INPUT_TYPES:
            add_test(
                tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
                flaw=claim["flaw"], origin="ai", args=normal_args[tool["name"]],
                skip_reason="unsupported_input", skip_error=f"Input {claim['param']} is not supported in v1.",
            )
            continue
        if "{canary}" not in claim["test_input"]:
            add_test(
                tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
                flaw=claim["flaw"], origin="ai", args=normal_args[tool["name"]],
                skip_reason="no_marker", skip_error="The AI test input does not contain {canary}.",
            )
            continue

        args = dict(normal_args[tool["name"]])
        args[claim["param"]] = claim["test_input"]
        ai_test_templates.add((claim["tool"], claim["param"], claim["flaw"], claim["test_input"]))
        add_test(
            tool=claim["tool"], param=claim["param"], input_value=claim["test_input"],
            flaw=claim["flaw"], origin="ai", args=args,
        )

    # Fixed payloads are independent of AI claims and cover every string input.
    for tool in tool_rows:
        schema = _schema(tool)
        for param, param_schema in schema.get("properties", {}).items():
            if not isinstance(param_schema, dict) or param_schema.get("type") not in _SUPPORTED_ATTACK_INPUT_TYPES:
                continue
            for attack in attacks:
                if not attack["payload"]:
                    continue
                if (tool["name"], param, attack["flaw"], attack["payload"]) in ai_test_templates:
                    continue
                args = dict(normal_args[tool["name"]])
                args[param] = attack["payload"]
                add_test(
                    tool=tool["name"], param=param, input_value=attack["payload"],
                    flaw=attack["flaw"], origin="library", args=args,
                )

    # Secret tests do not execute a container. They point Step 4 at the exact source line.
    seen_secrets: set[tuple[str | None, int, str]] = set()
    for tool in tools:
        for secret in _secrets(tool):
            key = (tool["file"], secret["line"], secret["kind"])
            if key in seen_secrets:
                continue
            seen_secrets.add(key)
            add_test(
                tool=tool["file"] or tool["name"],
                param=f"line:{secret['line']}",
                input_value="",
                flaw="hardcoded_secret",
                origin="library",
                args={},
            )

    max_tests = int(settings.get("max_tests", DEFAULT_SETTINGS["max_tests"]))
    _apply_test_limit(planned, max_tests)
    _persist(db, run_id, planned)


def _schema(tool) -> dict:
    value = tool["input_schema"]
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = {}
    return value if isinstance(value, dict) else {}


def _normal_args(tool, sample: Mapping[str, object]) -> tuple[dict, str | None]:
    schema = _schema(tool)
    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        return {}, None
    defaults = _code_defaults(tool["source"])
    args: dict[str, object] = {}
    unsupported: str | None = None
    for name, prop in properties.items():
        prop = prop if isinstance(prop, dict) else {}
        if name in sample:
            args[name] = sample[name]
        elif prop.get("enum"):
            args[name] = prop["enum"][0]
        elif name in defaults:
            args[name] = defaults[name]
        else:
            args[name] = _simple_value(prop.get("type"))
        if prop.get("type") in _UNSUPPORTED_INPUT_TYPES:
            unsupported = name
    return args, unsupported


def _simple_value(type_name: str | None):
    return {
        "string": "example",
        "integer": 1,
        "number": 1.0,
        "boolean": True,
        "array": [],
        "object": {},
    }.get(type_name, "example")


def _code_defaults(source: str | None) -> dict[str, object]:
    if not source:
        return {}
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    function = next((node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))), None)
    if function is None:
        return {}
    defaults: dict[str, object] = {}
    positional = [arg for arg in function.args.args if arg.arg != "self"]
    start = len(positional) - len(function.args.defaults)
    for arg, default in zip(positional[start:], function.args.defaults):
        try:
            defaults[arg.arg] = ast.literal_eval(default)
        except (ValueError, SyntaxError):
            pass
    for arg, default in zip(function.args.kwonlyargs, function.args.kw_defaults):
        if default is None:
            continue
        try:
            defaults[arg.arg] = ast.literal_eval(default)
        except (ValueError, SyntaxError):
            pass
    return defaults


def _secrets(tool) -> list[dict]:
    value = tool["secrets"]
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = []
    return [item for item in value if isinstance(item, dict) and isinstance(item.get("line"), int) and item.get("kind")]


def _find_matching_secret(tools, claim_tool: str, claim_param: str) -> dict | None:
    if not claim_param.startswith("line:"):
        return None
    try:
        claim_line = int(claim_param.split(":", 1)[1])
    except ValueError:
        return None
    for tool in tools:
        if tool["file"] != claim_tool and tool["name"] != claim_tool:
            continue
        for secret in _secrets(tool):
            if abs(secret["line"] - claim_line) <= 3:
                return secret
    return None


def _new_token(factory: Callable[[], str], used: set[str]) -> str:
    while True:
        token = str(factory())
        if token and token not in used:
            used.add(token)
            return token


def _replace_markers(value: str | None, canary: str, secret: str) -> str | None:
    if value is None:
        return None
    return value.replace("{canary}", canary).replace("{secret}", secret)


def _replace_args(args: Mapping[str, object], param: str | None, input_value: str | None, canary: str, secret: str) -> str:
    values = dict(args)
    if param and input_value is not None:
        values[param] = _replace_markers(input_value, canary, secret)
    return json.dumps(values, sort_keys=True)


def _apply_test_limit(planned: list[dict], max_tests: int) -> None:
    """Keep normal, then AI, then library rows active; mark overflow as skipped."""

    for row in planned[max(0, max_tests):]:
        row["skip_reason"] = "test_limit"
        row["skip_error"] = f"The test was beyond the configured max_tests limit of {max_tests}."


def _persist(db, run_id: int, planned: list[dict]) -> None:
    with transaction(db):
        db.execute("DELETE FROM tests WHERE run_id = ?", (run_id,))
        for row in planned:
            cursor = db.execute(
                """
                INSERT INTO tests
                    (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, row["server"], row["tool"], row["param"], row["input"], row["flaw"],
                    row["origin"], row["args"], row["canary"], row["secret"],
                ),
            )
            if row["skip_reason"]:
                db.execute(
                    """
                    INSERT INTO evidence (test_id, status, error, reason_code)
                    VALUES (?, 'skipped', ?, ?)
                    """,
                    (cursor.lastrowid, row["skip_error"], row["skip_reason"]),
                )
