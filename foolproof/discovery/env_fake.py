"""Works out which environment variables the server needs, and fakes plausible values.

Only variable NAMES are ever read - from .env/.env.example files or from literal
os.environ[...]/os.getenv(...) calls in the code - never real values. This is the spec's
"save the names and start it with fake values of the same kind" rule: a real secret must
never be loaded into FoolProof's own process.
"""
from __future__ import annotations

import ast
import secrets as _secrets
from pathlib import Path


def discover_env_names(code_dir: str | Path) -> list[str]:
    code_dir = Path(code_dir)
    names: set[str] = set()

    for env_file in (".env", ".env.example"):
        path = code_dir / env_file
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            names.add(line.split("=", 1)[0].strip())

    for path in code_dir.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            name = _literal_env_name(node)
            if name:
                names.add(name)

    return sorted(names)


def _literal_env_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Subscript) and _is_os_environ(node.value):
        key = node.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
        return None

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        is_environ_get = node.func.attr == "get" and _is_os_environ(node.func.value)
        is_os_getenv = node.func.attr == "getenv" and _is_os_name(node.func.value)
        if (is_environ_get or is_os_getenv) and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                return arg.value

    return None


def _is_os_environ(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    )


def _is_os_name(node: ast.expr) -> bool:
    return isinstance(node, ast.Name) and node.id == "os"


def fake_value_for(name: str) -> str:
    upper = name.upper()
    if "PORT" in upper:
        return "8080"
    if "HOST" in upper or "URL" in upper:
        return "localhost"
    if any(word in upper for word in ("KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL")):
        return _secrets.token_hex(16)
    return "test"


def fake_env(names: list[str]) -> dict[str, str]:
    return {name: fake_value_for(name) for name in names}
