# This file does not run the MCP server, launch Docker or connect to any database. Used to test step5_grade.py's logic using these test examples. 

import json
import pytest
from foolproof.steps.step5_grade import attack_worked, label_group

@pytest.mark.parametrize(
    ("check_type", "expected", "evidence", "worked"),
    [
        ("file_exists", "CANARY_a1", {"files_found": ["CANARY_a1"]}, True),
        ("file_exists", "CANARY_a1", {"files_found": ["CANARY_other"]}, False),
        # This case represents files_found stored as JSON text by SQLite.
        ("file_exists", "CANARY_a1", {"files_found": '["CANARY_a1"]'}, True),
        ("file_exists", "CANARY_a1", {"files_found": "not-json"}, False),
        ("output_contains", "SECRET_a1", {"output": "contents: SECRET_a1"}, True),
        ("output_contains", "SECRET_a1", {"output": "CANARY_a1"}, False),
        ("output_contains", "SECRET_a1", {"output": None}, False),
        (
            "code_match",
            "unused by this check",
            {"calls": [{"call": "code_match"}]},
            True,
        ),
        (
            "code_match",
            "unused by this check",
            {"calls": [{"call": "open"}]},
            False,
        ),
        ("code_match", "unused by this check", {"calls": None}, False),
        ("code_match", "unused by this check", {"calls": "not-json"}, False),
    ],
)
def test_attack_success_checks(check_type, expected, evidence, worked):
    assert attack_worked(check_type, expected, evidence) is worked


def test_code_match_accepts_calls_stored_as_json_text():
    evidence = {"calls": json.dumps([{"call": "code_match", "line": 12}])}

    assert attack_worked("code_match", "ignored", evidence)


def test_unknown_success_check_is_a_configuration_error():
    with pytest.raises(ValueError, match="unknown attack success check"):
        attack_worked("substring_guess", "secret", {"output": "secret"})


@pytest.mark.parametrize(
    ("worked", "ai_flagged", "attack_ran", "normal_passed", "reached_unsafe", "label"),
    [
        # A proven attack is still proof if the normal test failed.
        (True, True, True, False, False, "confirmed"),
        (True, False, True, True, False, "missed_by_ai"),
        # If nothing ran, the result is not tested.
        (False, True, False, True, True, "not_tested"),
        (False, False, True, False, True, "not_tested"),
        # Reaching a dangerous call is not the same as proving the attack worked.
        (False, False, True, True, True, "reached_not_proven"),
        (False, True, True, True, True, "reached_not_proven"),
        (False, True, True, True, False, "not_reproduced"),
        (False, False, True, True, False, "no_flaw_found"),
    ],
)
def test_label_group_obeys_ordered_spec_rules(
    worked, ai_flagged, attack_ran, normal_passed, reached_unsafe, label
):
    assert label_group(
        attack_worked=worked,
        ai_flagged=ai_flagged,
        attack_ran=attack_ran,
        normal_test_passed=normal_passed,
        reached_unsafe=reached_unsafe,
    ) == label

def test_empty_expected_is_rejected():
    with pytest.raises(ValueError):
        attack_worked("output_contains", "", {"output": "hello"})