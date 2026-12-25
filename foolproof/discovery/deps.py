"""Installs the target server's dependencies so it can actually run.

Tries requirements.txt first, since that's what most small MCP servers ship. If that's
missing or installing from it fails, falls back to walking every import statement in the
codebase and installing those instead - the spec's "work them out from the imports"
fallback.
"""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

from ..errors import FoolProofError

# A handful of import names that don't match their PyPI package name.
_IMPORT_TO_PACKAGE = {
    "yaml": "pyyaml",
    "dotenv": "python-dotenv",
    "mcp": "mcp",
    "fastmcp": "fastmcp",
}

try:
    _STDLIB = set(sys.stdlib_module_names)
except AttributeError:  # pragma: no cover - Python < 3.10
    _STDLIB = set()


def _default_run_pip(packages: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pip", "install", "-q", *packages],
        capture_output=True,
        text=True,
    )


def ensure_dependencies(code_dir: str | Path, run_pip=None) -> None:
    """`run_pip` can be injected so tests avoid touching the real network/pip."""
    run_pip = run_pip or _default_run_pip
    code_dir = Path(code_dir)
    packages = _find_requirements(code_dir)

    if packages is None:
        packages = infer_requirements_from_imports(code_dir)

    if not packages:
        return

    result = run_pip(packages)
    if result.returncode == 0:
        return

    inferred = [pkg for pkg in infer_requirements_from_imports(code_dir) if pkg not in packages]
    if inferred:
        retry = run_pip(inferred)
        if retry.returncode == 0:
            return

    failed_pkg = packages[0] if packages else "unknown"
    raise FoolProofError(
        "install_failed",
        f"Could not install the server's dependencies (first failure: {failed_pkg}).",
        package=failed_pkg,
        stderr=(result.stderr or "")[-2000:],
    )


def _find_requirements(code_dir: Path) -> list[str] | None:
    req_file = code_dir / "requirements.txt"
    if not req_file.exists():
        # pyproject-only projects fall through to infer_requirements_from_imports - parsing
        # pyproject.toml's dependency table is intentionally out of scope for v1.
        return None
    lines = [
        line.strip()
        for line in req_file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    return lines or None


def infer_requirements_from_imports(code_dir: str | Path) -> list[str]:
    code_dir = Path(code_dir)
    names: set[str] = set()

    for path in code_dir.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    names.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names.add(node.module.split(".")[0])

    return sorted(_IMPORT_TO_PACKAGE.get(name, name) for name in names if name not in _STDLIB)
