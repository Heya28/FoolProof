"""Step 1: Discover server.

discover(db, run_id) -> None

Reads runs.code_dir / runs.settings. Writes `tools` rows and runs.launch, in one
transaction. No AI - the whole point of this step is to be a fixed-rule, reproducible
ground truth that both feeds the AI's review (Step 2) and later grades it (Step 5). See
discovery/taint.py's module docstring for why that independence matters.

If the server never starts, this step fails outright (server_did_not_start) and writes
nothing - it does not fall back to a static-only partial result. That mirrors the spec's
own edge-case table, and keeps the "a step crashes halfway -> none of its writes are kept"
rule simple: either Step 1 fully succeeds, or it leaves no `tools` rows at all.
"""
from __future__ import annotations

import json
import sqlite3

from ..db import transaction
from ..discovery import deps, env_fake, reconcile, sandbox_launch, secrets, source_scan
from ..errors import FoolProofError


def discover(db: sqlite3.Connection, run_id: int) -> None:
    run = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise FoolProofError("run_not_found", f"No run with id {run_id}.")

    code_dir = run["code_dir"]
    settings = json.loads(run["settings"])
    server_name = run["server"]

    deps.ensure_dependencies(code_dir)

    static_surface = source_scan.scan_codebase(code_dir)

    env_names = env_fake.discover_env_names(code_dir)
    fake_env = env_fake.fake_env(env_names)

    command = sandbox_launch.resolve_start_command(code_dir, settings)
    image_tag = f"foolproof-run-{run_id}"
    run_command = sandbox_launch.start_server(code_dir, command, fake_env, image_tag)

    live_surface = sandbox_launch.list_server_surface(
        run_command, timeout_s=settings.get("call_timeout_s", 10)
    )

    start_file = command[-1] if command else ""
    rows = reconcile.merge(static_surface, live_surface, start_file)

    for row in rows:
        if row["source"]:
            redacted, secret_log = secrets.redact(row["source"])
            row["redacted"] = redacted
            row["secrets"] = secret_log

    launch = {"command": command, "transport": "stdio", "env_names": env_names}
    _persist(db, run_id, server_name, rows, launch)


def _persist(db: sqlite3.Connection, run_id: int, server_name: str, rows: list[dict], launch: dict) -> None:
    with transaction(db):
        # a step that's run again replaces its own prior rows rather than duplicating them
        db.execute("DELETE FROM tools WHERE run_id = ?", (run_id,))
        for row in rows:
            db.execute(
                """
                INSERT INTO tools
                    (run_id, server, kind, name, description, input_schema, source, redacted,
                     listed, file, line, reaches, secrets)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    server_name,
                    row["kind"],
                    row["name"],
                    row["description"],
                    json.dumps(row["input_schema"]),
                    row["source"],
                    row["redacted"],
                    row["listed"],
                    row["file"],
                    row["line"],
                    json.dumps(row["reaches"]),
                    json.dumps(row["secrets"]),
                ),
            )
        db.execute("UPDATE runs SET launch = ? WHERE id = ?", (json.dumps(launch), run_id))
