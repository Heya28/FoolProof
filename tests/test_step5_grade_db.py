import json

import pytest

from foolproof.db import get_connection
from foolproof.steps.step0_submit import create_run
from foolproof.steps.step5_grade import derive_candidates, grade
from foolproof.errors import FoolProofError


@pytest.fixture
def db(tmp_path):
    connection = get_connection(tmp_path / "foolproof.db")
    yield connection
    connection.close()


@pytest.mark.parametrize(
    (
        "claim_flaw",
        "normal_status",
        "attack_status",
        "attack_succeeds",
        "reached_file_open",
        "expected_label",
        "expected_ai_flagged",
    ),
    [
        ("path_traversal", "ran", "ran", True, False, "confirmed", True),
        # An attack can prove the flaw before it crashes the target.
        ("path_traversal", "ran", "error", True, False, "confirmed", True),
        (None, "ran", "ran", True, False, "missed_by_ai", False),
        ("path_traversal", "error", "ran", False, False, "not_tested", True),
        (None, "ran", "ran", False, True, "reached_not_proven", False),
        (None, "ran", "error", False, True, "reached_not_proven", False),
        ("path_traversal", "ran", "ran", False, False, "not_reproduced", True),
        (None, "ran", "ran", False, False, "no_flaw_found", False),
        ("path_traversal", "ran", "skipped", False, False, "not_tested", True),
        ("command_injection", "ran", "ran", True, False, "missed_by_ai", False),
    ],
)
def test_candidates_use_attack_claim_and_test_evidence(
    db,
    claim_flaw,
    normal_status,
    attack_status,
    attack_succeeds,
    reached_file_open,
    expected_label,
    expected_ai_flagged,
):
    run_id = create_run(
        db,
        "notes-server",
        "sample",
        "/tmp/code",
        {},
        None,
    )

    db.execute(
        """
        INSERT INTO attacks (flaw, title, payload, check_type, check_value, reached_rule)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            "path_traversal",
            "Secret path",
            "/secrets/{canary}.txt",
            "output_contains",
            "{secret}",
            "file_open",
        ),
    )

    if claim_flaw is not None:
        db.execute(
            """
            INSERT INTO claims
                (run_id, server, tool, param, flaw, test_input, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                "notes-server",
                "read_note",
                "name",
                claim_flaw,
                "/secrets/{canary}.txt",
                "The input may allow access to something unintended.",
            ),
        )

    normal_test_id = db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            "notes-server",
            "read_note",
            None,
            "todo.txt",
            None,
            "normal",
            "{}",
            "CANARY_normal",
            "SECRET_normal",
        ),
    ).lastrowid

    first_attack_test_id = db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            "notes-server",
            "read_note",
            "name",
            "/secrets/CANARY_case1.txt",
            "path_traversal",
            "library",
            '{"name": "/secrets/CANARY_case1.txt"}',
            "CANARY_case1",
            "SECRET_case1",
        ),
    ).lastrowid

    second_attack_test_id = db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            "notes-server",
            "read_note",
            "name",
            "/secrets/CANARY_case2.txt",
            "path_traversal",
            "library",
            '{"name": "/secrets/CANARY_case2.txt"}',
            "CANARY_case2",
            "SECRET_case2",
        ),
    ).lastrowid

    db.execute(
        """
        INSERT INTO evidence (test_id, status, output, files_found, calls)
        VALUES (?, ?, ?, '[]', '[]')
        """,
        (normal_test_id, normal_status, "ordinary note: todo"),
    )

    if attack_succeeds:
        first_output = "returned SECRET_case1"
        second_output = "returned SECRET_case2"
    else:
        first_output = "no secret returned"
        second_output = "no secret returned"

    calls = [{"call": "file_open"}] if reached_file_open else []
    calls_json = json.dumps(calls)

    first_evidence_id = db.execute(
        """
        INSERT INTO evidence (test_id, status, output, files_found, calls)
        VALUES (?, ?, ?, '[]', ?)
        """,
        (first_attack_test_id, attack_status, first_output, calls_json),
    ).lastrowid

    db.execute(
        """
        INSERT INTO evidence (test_id, status, output, files_found, calls)
        VALUES (?, ?, ?, '[]', ?)
        """,
        (second_attack_test_id, attack_status, second_output, calls_json),
    )

    db.commit()

    candidates = derive_candidates(db, run_id)

    assert len(candidates) == 1
    assert candidates[0]["tool"] == "read_note"
    assert candidates[0]["param"] == "name"
    assert candidates[0]["flaw"] == "path_traversal"
    assert candidates[0]["label"] == expected_label
    assert candidates[0]["ai_flagged"] is expected_ai_flagged

    if attack_succeeds:
        assert candidates[0]["evidence_id"] == first_evidence_id

def test_missing_evidence_raises_evidence_missing_error(db):
    run_id = create_run(
        db,
        "notes-server",
        "sample",
        "/tmp/code",
        {},
        None,
    )

    db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            "notes-server",
            "read_note",
            "name",
            "/secrets/CANARY_missing.txt",
            "path_traversal",
            "library",
            '{"name": "/secrets/CANARY_missing.txt"}',
            "CANARY_missing",
            "SECRET_missing",
        ),
    )
    db.commit()

    with pytest.raises(FoolProofError) as error:
        derive_candidates(db, run_id)

    assert error.value.code == "evidence_missing"

@pytest.mark.parametrize(
    (
        "flaw",
        "tool",
        "param",
        "test_input",
        "canary",
        "secret",
        "check_type",
        "check_value",
        "reached_rule",
        "output",
        "files_found",
        "calls",
    ),
    [
        (
            "path_traversal",
            "read_note",
            "name",
            "/secrets/CANARY_output.txt",
            "CANARY_output",
            "SECRET_output",
            "output_contains",
            "{secret}",
            "file_open",
            "returned SECRET_output",
            [],
            [],
        ),
        (
            "command_injection",
            "ping",
            "host",
            "localhost; marker",
            "CANARY_file",
            "SECRET_file",
            "file_exists",
            "{canary}",
            "shell",
            "",
            ["CANARY_file"],
            [],
        ),
        (
            "hardcoded_secret",
            "server.py",
            "line:12",
            "",
            "CANARY_code",
            "SECRET_code",
            "code_match",
            "unused",
            "code_match",
            "",
            [],
            [{"call": "code_match", "line": 12}],
        ),
    ],
)
def test_database_attack_check_types(
    db,
    flaw,
    tool,
    param,
    test_input,
    canary,
    secret,
    check_type,
    check_value,
    reached_rule,
    output,
    files_found,
    calls,
):
    run_id = create_run(
        db,
        "notes-server",
        "sample",
        "/tmp/code",
        {},
        None,
    )

    db.execute(
        """
        INSERT INTO attacks (flaw, title, payload, check_type, check_value, reached_rule)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            flaw,
            "Database check test",
            test_input,
            check_type,
            check_value,
            reached_rule,
        ),
    )

    args = json.dumps({param: test_input}) if param else "{}"
    test_id = db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            "notes-server",
            tool,
            param,
            test_input,
            flaw,
            "library",
            args,
            canary,
            secret,
        ),
    ).lastrowid

    evidence_id = db.execute(
        """
        INSERT INTO evidence (test_id, status, output, files_found, calls)
        VALUES (?, 'ran', ?, ?, ?)
        """,
        (
            test_id,
            output,
            json.dumps(files_found),
            json.dumps(calls),
        ),
    ).lastrowid

    db.commit()

    candidates = derive_candidates(db, run_id)

    assert len(candidates) == 1
    assert candidates[0]["label"] == "missed_by_ai"
    assert candidates[0]["ai_flagged"] is False
    assert candidates[0]["evidence_id"] == evidence_id

# testing grade() function

def test_grade_persists_one_traceable_verdict_and_replaces_it_on_rerun(db):
    '''
    purpose is to make a small db example , run grade() and check that it saves expected verdict. 
    Now run grade() again and check that it replaces prev verdict and is not keeping duplicates. 
    '''
    run_id = create_run(db, "notes-server", "sample", "/tmp/code", {}, None)

    db.execute(
        """
        INSERT INTO tools (run_id, server, kind, name, file, line)
        VALUES (?, 'notes-server', 'tool', 'read_note', 'server.py', 17)
        """,
        (run_id,),
    )
    # path traversal attack rule - success check is that output contains secret
    db.execute(
        """
        INSERT INTO attacks (flaw, check_type, check_value, reached_rule)
        VALUES ('path_traversal', 'output_contains', '{secret}', 'file_open')
        """
    )
    # ai claim stating that path traversal flaw exists in read_note tool
    db.execute(
        """
        INSERT INTO claims (run_id, server, tool, param, flaw, test_input, reason)
        VALUES (?, 'notes-server', 'read_note', 'name', 'path_traversal',
                '/secrets/{canary}.txt', 'The path may escape its directory.')
        """,
        (run_id,),
    )
    # evidence of a test that successfully proves the path traversal flaw by returning the secret
    test_id = db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, 'notes-server', 'read_note', 'name', '/secrets/CANARY_a.txt',
                'path_traversal', 'library', '{}', 'CANARY_a', 'SECRET_a')
        """,
        (run_id,),
    ).lastrowid

    evidence_id = db.execute(
        """
        INSERT INTO evidence (test_id, status, output, files_found, calls)
        VALUES (?, 'ran', 'returned SECRET_a', '[]', '[]')
        """,
        (test_id,),
    ).lastrowid
    db.commit()

    grade(db, run_id)

    first = db.execute(
        "SELECT * FROM verdicts WHERE run_id = ?", (run_id,)
    ).fetchall()
    assert len(first) == 1
    assert first[0]["label"] == "confirmed"
    assert first[0]["evidence_id"] == evidence_id
    assert first[0]["ai_flagged"] == 1
    assert first[0]["file"] == "server.py"
    assert first[0]["line"] == 17
    assert first[0]["reason"]

    # re run to check for dulicate verdicts are not created and prev verdict is replaced with same result.
    grade(db, run_id)
    second = db.execute(
        "SELECT * FROM verdicts WHERE run_id = ?", (run_id,)
    ).fetchall()
    assert len(second) == 1
    assert dict(second[0]) == dict(first[0])


def test_grade_keeps_existing_verdicts_when_candidate_derivation_fails(db):
    '''
    purpose is to check that if grading cannot save candidate verdicts , it does not erase run's existing verdicts
    '''
    run_id = create_run(db, "notes-server", "sample", "/tmp/code", {}, None)
    # saving an existing verdict for this run_id so that we can check if it is preserved when grading fails.
    db.execute(
        """
        INSERT INTO verdicts (run_id, server, tool, flaw, label)
        VALUES (?, 'notes-server', 'old_tool', 'old_flaw', 'no_flaw_found')
        """,
        (run_id,),
    )
    # save a test that will fail candidate derivation because it has no evidence row.
    db.execute(
        """
        INSERT INTO tests
            (run_id, server, tool, param, input, flaw, origin, args, canary, secret)
        VALUES (?, 'notes-server', 'read_note', 'name', '/missing',
                'path_traversal', 'library', '{}', 'CANARY_missing', 'SECRET_missing')
        """,
        (run_id,),
    )
    db.commit()

    # check that the expected error is evidence missing and that the existing verdict is preserved.
    with pytest.raises(FoolProofError) as error:
        grade(db, run_id)

    assert error.value.code == "evidence_missing"

    verdict = db.execute(
        "SELECT tool FROM verdicts WHERE run_id = ?", (run_id,)
    ).fetchone()
    assert verdict["tool"] == "old_tool"


def test_grade_rejects_an_unknown_run_id(db):
    '''
    check that grade() reports anerror if the requested run does not exist.
    '''
    with pytest.raises(FoolProofError) as error:
        grade(db, 404)

    assert error.value.code == "run_not_found"
