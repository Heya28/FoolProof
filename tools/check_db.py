#!/usr/bin/env python3
"""Verifies a database's state matches what a given step's contract promises.

Usage:
    python tools/check_db.py foolproof.db --step 0
    python tools/check_db.py foolproof.db --step 1
    python tools/check_db.py foolproof.db --step 2
    python tools/check_db.py foolproof.db --step 3
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from foolproof.db import get_connection  # noqa: E402
from foolproof.steps.step5_grade import derive_candidates  # noqa: E402


def check_step_0(db) -> list[str]:
    problems = []
    runs = db.execute("SELECT * FROM runs").fetchall()
    if not runs:
        problems.append("no runs row found")
        return problems

    run = runs[-1]
    for col in ("server", "source", "code_dir", "settings", "status", "step"):
        if run[col] is None:
            problems.append(f"runs.{col} is NULL")

    if run["status"] not in ("pending", "processing", "done", "failed"):
        problems.append(f"runs.status has an unexpected value: {run['status']}")

    code_dir = Path(run["code_dir"])
    if not code_dir.exists():
        problems.append(f"code_dir does not exist: {code_dir}")
    elif (code_dir / ".env").exists():
        problems.append(".env was copied into the code folder - it must be excluded")

    try:
        json.loads(run["settings"])
    except (TypeError, json.JSONDecodeError):
        problems.append("runs.settings is not valid JSON")

    return problems


def check_step_1(db) -> list[str]:
    problems = check_step_0(db)
    run = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()

    if run["launch"] is None:
        problems.append("runs.launch was not set")
    else:
        launch = json.loads(run["launch"])
        for key in ("command", "transport", "env_names"):
            if key not in launch:
                problems.append(f"runs.launch missing key: {key}")
        if launch.get("transport") != "stdio":
            problems.append("runs.launch.transport must be 'stdio' in v1")

    rows = db.execute("SELECT * FROM tools WHERE run_id = ?", (run["id"],)).fetchall()
    if not rows:
        problems.append("no tools rows were written")
        return problems

    # Note: `tools.source` is intentionally still populated here. Clearing it once the
    # run ends is run_worker's job (steps/step0_submit.py), not discover()'s own contract -
    # this check calls discover() directly, bypassing the worker, to test Step 1 in
    # isolation per the spec's "building in parallel" workflow. See test_step0_submit.py
    # for the worker-level clearing check.
    for row in rows:
        if row["kind"] not in ("tool", "resource", "prompt", "file"):
            problems.append(f"tools.kind has an unexpected value: {row['kind']}")
        for json_col in ("input_schema", "reaches", "secrets"):
            try:
                if row[json_col] is not None:
                    json.loads(row[json_col])
            except json.JSONDecodeError:
                problems.append(f"tools.{json_col} for '{row['name']}' is not valid JSON")

    names = [(r["kind"], r["name"]) for r in rows]
    if len(names) != len(set(names)):
        problems.append("tools has duplicate (kind, name) pairs within one run")

    return problems


def check_step_2(db) -> list[str]:
    problems = check_step_1(db)
    run = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    if run["prompt_version"] is None:
        problems.append("runs.prompt_version was not set")
    if run["seed"] is None:
        problems.append("runs.seed was not set")
    try:
        raw_replies = json.loads(run["raw_replies"])
        if not isinstance(raw_replies, list):
            problems.append("runs.raw_replies is not a JSON list")
    except (TypeError, json.JSONDecodeError):
        problems.append("runs.raw_replies is not valid JSON")
    if run["ai_said_safe"] not in (0, 1):
        problems.append("runs.ai_said_safe must be 0 or 1")
    for claim in db.execute("SELECT * FROM claims WHERE run_id = ?", (run["id"],)):
        for column in ("server", "tool", "param", "flaw", "test_input", "reason"):
            if claim[column] is None:
                problems.append(f"claims.{column} is NULL for claim {claim['id']}")
    return problems


def check_step_3(db) -> list[str]:
    problems = check_step_2(db)
    run = db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    tests = db.execute("SELECT * FROM tests WHERE run_id = ? ORDER BY id", (run["id"],)).fetchall()
    if not tests:
        problems.append("no tests rows were written")
        return problems

    origins = {"normal": 0, "ai": 1, "library": 2}
    previous_origin = -1
    canaries = set()
    for test in tests:
        if test["origin"] not in origins:
            problems.append(f"tests.origin has an unexpected value: {test['origin']}")
        elif origins[test["origin"]] < previous_origin:
            problems.append("tests are not ordered normal, ai, library")
        else:
            previous_origin = origins[test["origin"]]
        if not test["canary"] or test["canary"] in canaries:
            problems.append("tests.canary is missing or duplicated")
        canaries.add(test["canary"])
        try:
            json.loads(test["args"])
        except (TypeError, json.JSONDecodeError):
            problems.append(f"tests.args is not valid JSON for test {test['id']}")

    skipped = db.execute(
        "SELECT t.id, e.status, e.reason_code FROM tests t LEFT JOIN evidence e ON e.test_id = t.id WHERE t.run_id = ? AND e.status = 'skipped'",
        (run["id"],),
    ).fetchall()
    for row in skipped:
        if not row["reason_code"]:
            problems.append(f"skipped test {row['id']} has no reason_code")

    claims = db.execute("SELECT tool, param, flaw FROM claims WHERE run_id = ?", (run["id"],)).fetchall()
    for claim in claims:
        found = db.execute(
            "SELECT 1 FROM tests WHERE run_id = ? AND tool = ? AND param = ? AND flaw = ? LIMIT 1",
            (run["id"], claim["tool"], claim["param"], claim["flaw"]),
        ).fetchone()
        if found is None:
            problems.append(f"claim {claim['tool']}.{claim['param']} has no matching test")

    settings = json.loads(run["settings"])
    max_tests = int(settings.get("max_tests", 500))
    active_count = db.execute(
        "SELECT COUNT(*) FROM tests t LEFT JOIN evidence e ON e.test_id = t.id WHERE t.run_id = ? AND e.status IS NULL",
        (run["id"],),
    ).fetchone()[0]
    if active_count > max_tests:
        problems.append(f"{active_count} active tests exceed max_tests={max_tests}")
    return problems


def check_step_5(db) -> list[str]:
    """Check that stored verdicts match deterministic Step 5 candidates."""
    problems = check_step_3(db)
    run = db.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    if run is None:
        return problems

    run_id = run["id"]
    try:
        candidates = derive_candidates(db, run_id)
    except Exception as exc:
        problems.append(f"could not derive Step 5 candidates: {exc}")
        return problems

    verdicts = db.execute(
        "SELECT * FROM verdicts WHERE run_id = ? ORDER BY id", (run_id,)
    ).fetchall()
    expected_by_key = {
        (row["server"], row["tool"], row["param"], row["flaw"]): row
        for row in candidates
    }
    actual_by_key = {}
    for verdict in verdicts:
        key = (
            verdict["server"], verdict["tool"], verdict["param"], verdict["flaw"]
        )
        if key in actual_by_key:
            problems.append(f"duplicate verdict for {key}")
        actual_by_key[key] = verdict

    if set(actual_by_key) != set(expected_by_key):
        problems.append("verdict groups do not match derived candidate groups")

    for key, candidate in expected_by_key.items():
        verdict = actual_by_key.get(key)
        if verdict is None:
            continue
        for column, expected in (
            ("label", candidate["label"]),
            ("evidence_id", candidate["evidence_id"]),
            ("ai_flagged", int(candidate["ai_flagged"])),
        ):
            if verdict[column] != expected:
                problems.append(f"verdict {key} has incorrect {column}")
        if not verdict["reason"]:
            problems.append(f"verdict {key} has no reason")

    return problems


_CHECKS = {
    0: check_step_0,
    1: check_step_1,
    2: check_step_2,
    3: check_step_3,
    5: check_step_5,
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("db_path")
    parser.add_argument("--step", type=int, required=True, choices=sorted(_CHECKS))
    args = parser.parse_args()

    db = get_connection(args.db_path)
    problems = _CHECKS[args.step](db)
    db.close()

    if problems:
        print(f"FAIL: step {args.step} - {len(problems)} problem(s)")
        for p in problems:
            print(f"  - {p}")
        sys.exit(1)

    print(f"OK: step {args.step} passes")


if __name__ == "__main__":
    main()
