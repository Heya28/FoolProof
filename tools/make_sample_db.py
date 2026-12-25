#!/usr/bin/env python3
"""Builds foolproof.db as it should look right before a given step runs, using the
samples/notes-server/ fixture. Lets each step's owner work without waiting on the
steps before theirs - see the spec's "Building in parallel" section.

Usage:
    python tools/make_sample_db.py --before 1   # right after Step 0 (run created, no tools yet)
    python tools/make_sample_db.py --before 2   # right after Step 1 (tools rows present)
    python tools/make_sample_db.py --before 3   # right after Step 3 (tests present)
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from foolproof.db import get_connection  # noqa: E402
from foolproof.models import DEFAULT_SETTINGS  # noqa: E402
from foolproof.steps.step0_submit import copy_code_safely, create_run  # noqa: E402

SAMPLE_SERVER_DIR = ROOT / "samples" / "notes-server"


def build_before_1(db_path: Path) -> int:
    """State right after Step 0: one `runs` row, code copied, no `tools` rows yet."""
    db = get_connection(db_path)
    code_dir = ROOT / "runs" / "sample" / "code"
    shutil.rmtree(code_dir.parent, ignore_errors=True)
    code_dir.mkdir(parents=True, exist_ok=True)
    copy_code_safely(SAMPLE_SERVER_DIR, code_dir)

    settings = dict(DEFAULT_SETTINGS)
    run_id = create_run(db, "notes-server", str(SAMPLE_SERVER_DIR), str(code_dir), settings, None)
    db.close()
    return run_id


def build_before_2(db_path: Path) -> int:
    """State right after Step 1: `tools` rows present, `runs.launch` set.

    Requires Docker and the `mcp` package to actually start the sample server - this is
    the one command in the toolkit that exercises the real sandbox, matching the spec's
    note that "the sample evidence comes from real attacks on a small demo server."
    """
    from foolproof.steps.step1_discover import discover  # lazy: needs docker/mcp/anyio installed

    run_id = build_before_1(db_path)
    db = get_connection(db_path)
    discover(db, run_id)
    db.close()
    return run_id


def build_before_3(db_path: Path) -> int:
    """Build a deterministic pre-Step-4 database without Docker or a live AI call."""
    run_id = build_before_1(db_path)
    db = get_connection(db_path)
    settings = {
        **DEFAULT_SETTINGS,
        "sample_inputs": {
            "ping": {"host": "localhost"},
            "read_note": {"name": "todo.txt"},
            "search_notes": {"query": "todo"},
        },
    }
    db.execute("UPDATE runs SET settings = ?, launch = ?, prompt_version = 'step2-v1', seed = 7, raw_replies = ?, ai_said_safe = 0 WHERE id = ?", (
        json.dumps(settings),
        json.dumps({"command": ["python", "server.py"], "transport": "stdio", "env_names": []}),
        json.dumps(['{"says_safe": false, "claims": []}']),
        run_id,
    ))
    tools = [
        ("tool", "ping", "Check a host.", {"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]}, "def ping(host): pass", "server.py", 1),
        ("tool", "read_note", "Read a note.", {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}, "def read_note(name): pass", "server.py", 2),
        ("tool", "search_notes", "Search notes.", {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}, "def search_notes(query): pass", "helpers.py", 3),
        ("tool", "health", "Check health.", {"type": "object", "properties": {}}, "def health(): pass", "server.py", 4),
        ("file", "server.py", None, {}, "API_KEY = '<SECRET>'", "server.py", 1),
    ]
    for kind, name, description, schema, source, file, line in tools:
        db.execute(
            """
            INSERT INTO tools
                (run_id, server, kind, name, description, input_schema, source, redacted,
                 listed, file, line, reaches, secrets)
            VALUES (?, 'notes-server', ?, ?, ?, ?, ?, ?, 1, ?, ?, '[]', '[]')
            """,
            (run_id, kind, name, description, json.dumps(schema), source, source, file, line),
        )
    db.executemany(
        "INSERT INTO claims (run_id, server, tool, param, flaw, test_input, reason) VALUES (?, 'notes-server', ?, ?, ?, ?, ?)",
        [
            (run_id, "ping", "host", "command_injection", "localhost || touch /tmp/{canary}", "shell input"),
            (run_id, "read_note", "name", "path_traversal", "/secrets/{canary}.txt?x=1", "path is not bounded"),
            (run_id, "missing_tool", "name", "path_traversal", "/secrets/{canary}.txt", "invented target"),
        ],
    )
    from foolproof.steps.step3_prepare import prepare

    db.executescript((ROOT / "attacks.sql").read_text())
    prepare(db, run_id)
    db.close()
    return run_id


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", type=int, required=True, choices=[1, 2, 3])
    parser.add_argument("--db", default="foolproof.db")
    args = parser.parse_args()

    db_path = Path(args.db)
    if db_path.exists():
        db_path.unlink()

    if args.before == 1:
        run_id = build_before_1(db_path)
    elif args.before == 2:
        run_id = build_before_2(db_path)
    else:
        run_id = build_before_3(db_path)

    print(json.dumps({"db": str(db_path), "run_id": run_id, "before_step": args.before}))


if __name__ == "__main__":
    main()
