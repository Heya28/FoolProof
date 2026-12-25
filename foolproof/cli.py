"""`foolproof submit <local-folder>` - the spec's "local folder path when run from the
command line" input, bypassing the HTTP API's zip/git upload entirely.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .db import get_connection
from .errors import FoolProofError
from .steps.step0_submit import get_run_status, submit_audit

DB_PATH = Path("foolproof.db")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="foolproof")
    subparsers = parser.add_subparsers(dest="command", required=True)

    submit_parser = subparsers.add_parser("submit", help="Submit a local folder for audit")
    submit_parser.add_argument("folder")
    submit_parser.add_argument("--start-command")
    submit_parser.add_argument("--sample-inputs", help="Path to a JSON file")
    submit_parser.add_argument("--model")
    submit_parser.add_argument(
        "--provider",
        choices=("dashscope", "ollama", "openai_compatible"),
        help="AI provider; defaults to DashScope unless set to ollama",
    )
    submit_parser.add_argument("--wait", action="store_true", help="Block until the run finishes")

    args = parser.parse_args(argv)

    if args.command == "submit":
        return _submit(args)
    return 1


def _submit(args: argparse.Namespace) -> int:
    db = get_connection(DB_PATH)
    try:
        sample_inputs = None
        if args.sample_inputs:
            sample_inputs = json.loads(Path(args.sample_inputs).read_text())

        result = submit_audit(
            db,
            local_folder=args.folder,
            start_command=args.start_command,
            sample_inputs=sample_inputs,
            model=args.model,
            provider=args.provider,
        )
        print(json.dumps(result))

        if args.wait:
            _wait_for_completion(db, result["run_id"])
        return 0
    except FoolProofError as exc:
        print(json.dumps(exc.to_dict()), file=sys.stderr)
        return 1
    finally:
        db.close()


def _wait_for_completion(db, run_id: int) -> None:
    while True:
        status = get_run_status(db, run_id)
        print(json.dumps(status))
        if status["status"] in ("done", "failed"):
            return
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())
