#!/usr/bin/env python3
"""Builds foolproof.db as it should look right before a given step runs, using the
samples/notes-server/ fixture. Lets each step's owner work without waiting on the
steps before theirs - see the spec's "Building in parallel" section.

Usage:
    python tools/make_sample_db.py --before 1   # right after Step 0 (run created, no tools yet)
    python tools/make_sample_db.py --before 2   # right after Step 1 (tools rows present)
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", type=int, required=True, choices=[1, 2])
    parser.add_argument("--db", default="foolproof.db")
    args = parser.parse_args()

    db_path = Path(args.db)
    if db_path.exists():
        db_path.unlink()

    if args.before == 1:
        run_id = build_before_1(db_path)
    else:
        run_id = build_before_2(db_path)

    print(json.dumps({"db": str(db_path), "run_id": run_id, "before_step": args.before}))


if __name__ == "__main__":
    main()
