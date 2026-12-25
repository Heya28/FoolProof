"""Step 0: Submit an audit.

Accepts a Python MCP server as a ZIP, a Git link, or (via the CLI) a local folder path;
copies it safely, records settings with defaults filled in, and starts the background
worker that runs Steps 1-7 in order.
"""
from __future__ import annotations

import datetime
import json
import shutil
import sqlite3
import threading
from pathlib import Path
from urllib.parse import urlparse

from ..api import git_fetch, uploads
from ..db import get_connection, transaction
from ..errors import FoolProofError
from ..models import DEFAULT_SETTINGS

_EXCLUDED_NAMES = {".env", ".git", "__pycache__", "venv", ".venv", "env"}

RUNS_ROOT = Path("runs")


def derive_server_name(source: str) -> str:
    """Basename of the ZIP's root folder / the git repo name (`.git` stripped) / the local
    folder's basename. Not specified by the API contract - see plan.md's "Open items"."""
    parsed = urlparse(source)
    if parsed.scheme in ("http", "https"):
        name = Path(parsed.path).stem
        return name or "server"
    return Path(source).resolve().name or "server"


def copy_code_safely(src_dir: str | Path, dest_dir: str | Path) -> None:
    src_dir = Path(src_dir)
    dest_dir = Path(dest_dir)

    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in _EXCLUDED_NAMES}

    shutil.copytree(src_dir, dest_dir, ignore=_ignore, dirs_exist_ok=True)


def read_env_var_names(code_dir: str | Path) -> list[str]:
    """Only the keys from a .env file are ever read - never the values."""
    names: list[str] = []
    path = Path(code_dir) / ".env"
    if not path.exists():
        return names
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            names.append(line.split("=", 1)[0].strip())
    return names


def parse_settings(raw: str | dict | None, known_tools: set[str] | None = None) -> dict:
    if raw is None:
        return dict(DEFAULT_SETTINGS)

    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise FoolProofError("invalid_settings", "The settings are not valid JSON.") from exc
    else:
        parsed = raw

    if not isinstance(parsed, dict):
        raise FoolProofError("invalid_settings", "The settings must be a JSON object.")

    settings = {**DEFAULT_SETTINGS, **parsed}

    if known_tools is not None and settings.get("sample_inputs"):
        unknown = set(settings["sample_inputs"]) - known_tools
        for name in unknown:
            del settings["sample_inputs"][name]
        settings["_dropped_sample_inputs"] = sorted(unknown)

    return settings


def create_run(db: sqlite3.Connection, server: str, source: str, code_dir: str, settings: dict, model: str | None) -> int:
    with transaction(db):
        cursor = db.execute(
            """
            INSERT INTO runs (started, model, server, source, code_dir, settings, status, step)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', 0)
            """,
            (
                datetime.datetime.now(datetime.UTC).isoformat(),
                model,
                server,
                source,
                code_dir,
                json.dumps(settings),
            ),
        )
        return cursor.lastrowid


def submit_audit(
    db: sqlite3.Connection,
    *,
    file: str | Path | None = None,
    git_url: str | None = None,
    local_folder: str | Path | None = None,
    start_command: str | None = None,
    sample_inputs: dict | None = None,
    model: str | None = None,
    provider: str | None = None,
) -> dict:
    """The orchestrator. `local_folder` is the CLI's direct-path input; `file`/`git_url`
    are the HTTP API's upload inputs. Exactly one of the three must be given."""
    given = [x for x in (file, git_url, local_folder) if x]
    if len(given) != 1:
        raise FoolProofError("one_source_needed", "Provide exactly one of: a ZIP file, a Git URL, or a local folder.")

    source = str(file or git_url or local_folder)
    server_name = derive_server_name(source)

    run_id = _next_run_id(db)
    code_dir = RUNS_ROOT / str(run_id) / "code"
    code_dir.mkdir(parents=True, exist_ok=True)

    try:
        if file:
            uploads.extract_zip_safely(file, code_dir)
        elif git_url:
            git_fetch.clone_repo(git_url, code_dir)
        else:
            local_path = Path(local_folder)
            if not any(local_path.rglob("*.py")):
                raise FoolProofError("no_python_code", "The folder contains no .py files.")
            copy_code_safely(local_path, code_dir)

        settings_input = dict(sample_inputs=sample_inputs) if sample_inputs is not None else {}
        if start_command:
            settings_input["start_command"] = start_command
        if provider:
            settings_input["provider"] = provider
        settings = parse_settings(settings_input)

        run_id = create_run(db, server_name, source, str(code_dir), settings, model)
    except FoolProofError:
        shutil.rmtree(code_dir.parent, ignore_errors=True)
        raise

    _start_worker(db, run_id)
    return {"run_id": run_id, "status": "pending", "step": 0, "error": None}


def _next_run_id(db: sqlite3.Connection) -> int:
    row = db.execute("SELECT COALESCE(MAX(id), 0) + 1 AS next_id FROM runs").fetchone()
    return row["next_id"]


def get_run_status(db: sqlite3.Connection, run_id: int) -> dict:
    run = db.execute("SELECT id, status, step, error_code, error FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise FoolProofError("run_not_found", f"No run with id {run_id}.")
    error = {"code": run["error_code"], "message": run["error"]} if run["error_code"] else None
    return {"run_id": run["id"], "status": run["status"], "step": run["step"], "error": error}


def delete_run(db: sqlite3.Connection, run_id: int) -> None:
    from ..sandbox.docker_runner import remove_image

    run = db.execute("SELECT code_dir FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise FoolProofError("run_not_found", f"No run with id {run_id}.")

    remove_image(f"foolproof-run-{run_id}")

    with transaction(db):
        db.execute("DELETE FROM runs WHERE id = ?", (run_id,))  # cascades to every linked table

    code_dir = Path(run["code_dir"])
    shutil.rmtree(code_dir.parent, ignore_errors=True)


def recover_interrupted_runs(db: sqlite3.Connection) -> None:
    with transaction(db):
        db.execute(
            "UPDATE runs SET status = 'failed', error_code = 'interrupted', "
            "error = 'The process restarted while this run was in progress.' "
            "WHERE status = 'processing'"
        )


_STEP_FUNCTIONS = {}  # populated lazily to avoid import cycles; see run_worker()


def run_worker(db: sqlite3.Connection, run_id: int) -> None:
    """Runs Steps 1-7 in order, persisting progress and clearing `tools.source` once the
    run ends (pass or fail) since it can hold real secrets."""
    with transaction(db):
        db.execute("UPDATE runs SET status = 'processing' WHERE id = ?", (run_id,))

    try:
        if not _STEP_FUNCTIONS:
            from .step1_discover import discover
            from .step2_review import review

            _STEP_FUNCTIONS[1] = discover
            _STEP_FUNCTIONS[2] = review

        for step_number, step_fn in sorted(_STEP_FUNCTIONS.items()):
            step_fn(db, run_id)
            with transaction(db):
                db.execute("UPDATE runs SET step = ? WHERE id = ?", (step_number, run_id))

        with transaction(db):
            db.execute("UPDATE runs SET status = 'done' WHERE id = ?", (run_id,))
    except FoolProofError as exc:
        with transaction(db):
            db.execute(
                "UPDATE runs SET status = 'failed', error_code = ?, error = ? WHERE id = ?",
                (exc.code, exc.message, run_id),
            )
    except Exception as exc:  # pragma: no cover - unexpected crash, not a modeled FoolProofError
        with transaction(db):
            db.execute(
                "UPDATE runs SET status = 'failed', error_code = ?, error = ? WHERE id = ?",
                ("internal_error", str(exc), run_id),
            )
    finally:
        with transaction(db):
            db.execute("UPDATE tools SET source = NULL WHERE run_id = ?", (run_id,))


def _start_worker(db: sqlite3.Connection, run_id: int) -> None:
    """Opens its own connection for the worker thread - sqlite3 connections are not meant
    to be shared across threads under concurrent write load."""
    db_path = db.foolproof_db_path

    def _run() -> None:
        worker_db = get_connection(db_path)
        try:
            run_worker(worker_db, run_id)
        finally:
            worker_db.close()

    threading.Thread(target=_run, daemon=True).start()
