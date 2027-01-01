"""Deterministic Step 5 success checks and verdict-label rules.

Database reads and writes are added after these small rules are independently
tested. This module never asks an AI whether an attack worked.
"""
from __future__ import annotations

import json
from collections.abc import Mapping


def attack_worked(check_type: str, expected: str, evidence: Mapping[str, object]) -> bool:
    """Apply one attack-library check to the evidence recorded for a test.

    JSON text is accepted for list-valued database columns as well as already
    decoded lists. Malformed or missing evidence cannot prove success. An
    unknown check type is a broken attack-library configuration, so it raises
    instead of silently turning a setup bug into a failed attack. An empty
    expected value raises for the same reason.
    """
    # "" is found inside any text, so it would wrongly prove success.
    if check_type in ("file_exists", "output_contains") and not expected:
        raise ValueError(f"empty expected value for check: {check_type}")
    if check_type == "file_exists":
        return expected in _json_list(evidence.get("files_found"))
    if check_type == "output_contains":
        output = evidence.get("output")
        return isinstance(output, str) and expected in output
    if check_type == "code_match":
        return any(
            isinstance(call, dict) and call.get("call") == "code_match"
            for call in _json_list(evidence.get("calls"))
        )
    raise ValueError(f"unknown attack success check: {check_type}")


def label_group(
    *,
    attack_worked: bool,
    ai_flagged: bool,
    attack_ran: bool,
    normal_test_passed: bool,
    reached_unsafe: bool,
) -> str:
    """Return the first matching Step 5 label, in build-spec priority order."""
    if attack_worked:
        return "confirmed" if ai_flagged else "missed_by_ai"
    if not attack_ran or not normal_test_passed:
        return "not_tested"
    if reached_unsafe:
        return "reached_not_proven"
    if ai_flagged:
        return "not_reproduced"
    return "no_flaw_found"


def _json_list(value: object) -> list:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return []
    return value if isinstance(value, list) else []