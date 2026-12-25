import json

import pytest

from foolproof.db import get_connection
from foolproof.errors import FoolProofError
from foolproof.steps.step0_submit import create_run
from foolproof.steps.step3_prepare import prepare


@pytest.fixture
def db(tmp_path):
    connection = get_connection(tmp_path / "foolproof.db")
    yield connection
    connection.close()


def _make_run(db, *, sample_inputs=None):
    run_id = create_run(
        db,
        "notes-server",
        "sample",
        "/tmp/code",
        {
            "provider": "dashscope",
            "model": "qwen3.8-flash",
            "sample_inputs": sample_inputs or {"ping": {"host": "localhost"}},
            "max_tests": 500,
        },
        None,
    )
    db.executemany(
        """
        INSERT INTO tools
            (run_id, server, kind, name, input_schema, source, secrets, file, line)
        VALUES (?, 'notes-server', ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (run_id, "file", "server.py", "{}", "API_KEY = '<SECRET>'", json.dumps([{"line": 1, "kind": "assigned_secret"}]), "server.py", 1),
            (run_id, "tool", "ping", json.dumps({"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]}), "def ping(host='127.0.0.1'): pass", "[]", "server.py", 2),
            (run_id, "tool", "read_note", json.dumps({"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}), "def read_note(name='todo.txt'): pass", "[]", "server.py", 3),
            (run_id, "tool", "structured", json.dumps({"type": "object", "properties": {"items": {"type": "array"}}, "required": ["items"]}), "def structured(items): pass", "[]", "server.py", 4),
        ],
    )
    db.executemany(
        "INSERT INTO attacks (flaw, title, payload, check_type, check_value, reached_rule) VALUES (?, ?, ?, ?, ?, ?)",
        [
            ("command_injection", "Command marker", "localhost && touch /tmp/{canary}", "file_exists", "{canary}", "shell"),
            ("path_traversal", "Secret path", "/secrets/{canary}.txt", "output_contains", "{secret}", "file_open"),
        ],
    )
    db.executemany(
        "INSERT INTO claims (run_id, server, tool, param, flaw, test_input, reason) VALUES (?, 'notes-server', ?, ?, ?, ?, ?)",
        [
            (run_id, "ping", "host", "command_injection", "localhost && touch /tmp/{canary}", "shell input"),
            (run_id, "read_note", "name", "path_traversal", "/secrets/{canary}.txt", "path is not bounded"),
            (run_id, "ghost", "name", "path_traversal", "/secrets/{canary}.txt", "missing tool"),
            (run_id, "ping", "host", "unknown_flaw", "localhost && touch /tmp/{canary}", "unknown flaw"),
            (run_id, "server.py", "line:1", "hardcoded_secret", "", "credential in source"),
            (run_id, "server.py", "line:99", "hardcoded_secret", "", "wrong line"),
            (run_id, "ping", "host", "command_injection", "localhost && touch /tmp/no-marker", "no canary"),
            (run_id, "structured", "items", "path_traversal", "/secrets/{canary}.txt", "unsupported type"),
        ],
    )
    db.commit()
    return run_id


def _rows(db, run_id):
    return db.execute("SELECT * FROM tests WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()


def test_prepare_creates_normal_ai_library_and_secret_rows(db):
    run_id = _make_run(db)

    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(50)]).__next__)

    rows = _rows(db, run_id)
    assert sum(row["origin"] == "normal" for row in rows) == 3
    assert sum(row["origin"] == "ai" for row in rows) == 7
    assert sum(row["origin"] == "library" for row in rows) == 3
    assert len({row["canary"] for row in rows}) == len(rows)
    assert len({row["secret"] for row in rows}) == len(rows)


def test_prepare_uses_sample_then_code_default_then_type_value(db):
    run_id = _make_run(db)
    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(30)]).__next__)

    normals = {row["tool"]: json.loads(row["args"]) for row in _rows(db, run_id) if row["origin"] == "normal"}
    assert normals["ping"]["host"] == "localhost"
    assert normals["read_note"]["name"] == "todo.txt"
    assert normals["structured"]["items"] == []


def test_prepare_replaces_marker_and_keeps_all_arguments(db):
    run_id = _make_run(db)
    prepare(db, run_id, token_factory=iter(["abc"] + [f"token{i}" for i in range(30)]).__next__)

    ai = next(row for row in _rows(db, run_id) if row["origin"] == "ai" and row["tool"] == "ping")
    args = json.loads(ai["args"])
    assert args["host"] == f"localhost && touch /tmp/{ai['canary']}"
    assert ai["input"] == f"localhost && touch /tmp/{ai['canary']}"


def test_matching_ai_and_library_payload_is_kept_once_as_ai(db):
    run_id = _make_run(db)
    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(50)]).__next__)

    rows = _rows(db, run_id)
    matching = [
        row for row in rows
        if row["tool"] == "ping" and row["param"] == "host"
        and row["flaw"] == "command_injection" and "CANARY_" in (row["input"] or "")
    ]
    assert [row["origin"] for row in matching] == ["ai"]


def test_unusable_claims_get_skipped_evidence(db):
    run_id = _make_run(db)
    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(50)]).__next__)

    skipped = db.execute(
        """
        SELECT t.tool, t.param, e.reason_code
        FROM tests t JOIN evidence e ON e.test_id = t.id
        WHERE t.run_id = ? AND e.status = 'skipped'
        """,
        (run_id,),
    ).fetchall()
    reasons = {(row["tool"], row["param"], row["reason_code"]) for row in skipped}
    assert ("ghost", "name", "target_not_found") in reasons
    assert ("ping", "host", "unknown_flaw") in reasons
    assert ("server.py", "line:99", "target_not_found") in reasons
    assert ("structured", "items", "unsupported_input") in reasons


def test_matching_hardcoded_secret_claim_has_no_ai_test(db):
    run_id = _make_run(db)
    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(50)]).__next__)

    rows = _rows(db, run_id)
    assert not any(
        row["origin"] == "ai" and row["flaw"] == "hardcoded_secret" and row["param"] == "line:1"
        for row in rows
    )
    assert any(row["origin"] == "library" and row["flaw"] == "hardcoded_secret" for row in rows)


def test_duplicate_ai_claim_is_planned_once(db):
    run_id = _make_run(db)
    db.execute(
        "INSERT INTO claims (run_id, server, tool, param, flaw, test_input, reason) VALUES (?, 'notes-server', 'ping', 'host', 'command_injection', 'localhost && touch /tmp/{canary}', 'duplicate')",
        (run_id,),
    )
    db.commit()
    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(50)]).__next__)

    matching = db.execute(
        """
        SELECT t.* FROM tests t
        LEFT JOIN evidence e ON e.test_id = t.id
        WHERE t.run_id = ? AND t.origin = 'ai' AND t.tool = 'ping'
          AND t.param = 'host' AND t.flaw = 'command_injection' AND e.id IS NULL
        """,
        (run_id,),
    ).fetchall()
    assert len(matching) == 1


def test_empty_attack_library_fails_before_writing_tests(db):
    run_id = _make_run(db)
    db.execute("DELETE FROM attacks")
    db.commit()

    with pytest.raises(FoolProofError) as exc_info:
        prepare(db, run_id)

    assert exc_info.value.code == "kb_empty"
    assert db.execute("SELECT COUNT(*) FROM tests WHERE run_id = ?", (run_id,)).fetchone()[0] == 0


def test_max_tests_keeps_priority_and_marks_overflow(db):
    run_id = _make_run(db)
    db.execute("UPDATE runs SET settings = json_set(settings, '$.max_tests', 3) WHERE id = ?", (run_id,))
    db.commit()

    prepare(db, run_id, token_factory=iter([f"token{i}" for i in range(50)]).__next__)

    rows = _rows(db, run_id)
    assert [row["origin"] for row in rows[:3]] == ["normal", "normal", "normal"]
    assert db.execute(
        "SELECT COUNT(*) FROM evidence e JOIN tests t ON t.id = e.test_id WHERE t.run_id = ? AND e.reason_code = 'test_limit'",
        (run_id,),
    ).fetchone()[0] == len(rows) - 3


def test_prepare_rerun_replaces_old_rows_and_skipped_evidence(db):
    run_id = _make_run(db)
    prepare(db, run_id, token_factory=iter([f"first{i}" for i in range(50)]).__next__)
    first_canaries = {row["canary"] for row in _rows(db, run_id)}

    prepare(db, run_id, token_factory=iter([f"second{i}" for i in range(50)]).__next__)
    second_rows = _rows(db, run_id)

    assert len(second_rows) == len(first_canaries)
    assert not first_canaries & {row["canary"] for row in second_rows}
    assert db.execute(
        "SELECT COUNT(*) FROM evidence e JOIN tests t ON t.id = e.test_id WHERE t.run_id = ? AND e.status = 'skipped'",
        (run_id,),
    ).fetchone()[0] > 0
