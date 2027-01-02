"""Deterministic Step 5 success checks and verdict-label rules.

Database reads and writes are added after these small rules are independently
tested. This module never asks an AI whether an attack worked.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from ..errors import FoolProofError
from ..db import transaction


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

def _load_test_rows(db, run_id: int):
    """Load this run's tests with their evidence, including tests missing evidence."""
    rows = db.execute(
        """
        SELECT
            t.id AS test_id,
            t.server,
            t.tool,
            t.param,
            t.flaw,
            t.origin,
            t.canary,
            t.secret,
            e.id AS evidence_id,
            e.status AS evidence_status,
            e.output,
            e.error,
            e.reason_code,
            e.files_found,
            e.calls
        FROM tests AS t
        LEFT JOIN evidence AS e ON e.test_id = t.id
        WHERE t.run_id = ?
        ORDER BY t.id
        """,
        (run_id,),
    ).fetchall()

    missing_test_ids = [
        row["test_id"]
        for row in rows
        if row["evidence_id"] is None
    ]
    if missing_test_ids:
        raise FoolProofError(
            "evidence_missing",
            f"Tests have no evidence rows: {missing_test_ids}",
        )

    return rows

def derive_candidates(db, run_id: int) -> list[dict]:
    """Calculate verdict candidates for one run without writing verdicts."""
    test_rows = _load_test_rows(db, run_id)

    claims = db.execute(
        """
        SELECT server, tool, param, flaw
        FROM claims
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    ).fetchall()

    attacks = db.execute(
        """
        SELECT flaw, check_type, check_value, reached_rule
        FROM attacks
        ORDER BY id
        """
    ).fetchall()

    # The current schema links tests to attack rules by flaw type.
    # Require all rules for a flaw to use the same success check.
    checks_by_flaw = {}
    reached_rules_by_flaw = {}
    for attack in attacks:
        flaw = attack["flaw"]
        if flaw is None:
            continue

        check = (attack["check_type"], attack["check_value"])
        previous_check = checks_by_flaw.get(flaw)
        if previous_check is not None and previous_check != check:
            raise ValueError(
                f"conflicting attack checks configured for flaw: {flaw}"
            )
        checks_by_flaw[flaw] = check

        if attack["reached_rule"]:
            reached_rules_by_flaw.setdefault(flaw, set()).add(
                attack["reached_rule"]
            )

    normal_passed_by_tool = {}
    groups = {}

    for row in test_rows:
        if row["origin"] == "normal":
            normal_passed_by_tool[row["tool"]] = row["evidence_status"] == "ran"
            continue

        if row["flaw"] is None:
            continue

        key = (row["server"], row["tool"], row["param"], row["flaw"])
        groups.setdefault(key, []).append(row)

    claims_by_finding = {
        (claim["server"], claim["tool"], claim["param"], claim["flaw"])
        for claim in claims
    }

    candidates = []
    for (server, tool, param, flaw), rows in sorted(
        groups.items(),
        key=lambda item: (
            item[0][0],
            item[0][1],
            item[0][2] or "",
            item[0][3],
        ),
    ):
        check = checks_by_flaw.get(flaw)
        reached_rules = reached_rules_by_flaw.get(flaw, set())

        attack_ran = False
        successful_rows = []
        reached_rows = []

        for row in rows:
            # An error means the attack was attempted but crashed. Step 4 may
            # still have recorded proof before the crash, so inspect that
            # evidence just like a normally completed attack.
            if row["evidence_status"] not in ("ran", "error"):
                continue

            attack_ran = True
            if check is None:
                raise ValueError(
                    f"no attack success check configured for flaw: {flaw}"
                )

            check_type, check_value = check
            expected = (check_value or "")
            expected = expected.replace("{canary}", row["canary"] or "")
            expected = expected.replace("{secret}", row["secret"] or "")

            evidence = {
                "output": row["output"],
                "files_found": row["files_found"],
                "calls": row["calls"],
            }

            if attack_worked(check_type, expected, evidence):
                successful_rows.append(row)

            calls = _json_list(row["calls"])
            if any(
                isinstance(call, dict)
                and call.get("call") in reached_rules
                for call in calls
            ):
                reached_rows.append(row)

        finding = (server, tool, param, flaw)
        ai_flagged = finding in claims_by_finding
        normal_test_passed = normal_passed_by_tool.get(tool, False)

        label = label_group(
            attack_worked=bool(successful_rows),
            ai_flagged=ai_flagged,
            attack_ran=attack_ran,
            normal_test_passed=normal_test_passed,
            reached_unsafe=bool(reached_rows),
        )

        if successful_rows:
            proof_row = min(successful_rows, key=lambda row: row["test_id"])
        elif reached_rows:
            proof_row = min(reached_rows, key=lambda row: row["test_id"])
        else:
            proof_row = min(rows, key=lambda row: row["test_id"])

        candidates.append(
            {
                "server": server,
                "tool": tool,
                "param": param,
                "flaw": flaw,
                "label": label,
                "evidence_id": proof_row["evidence_id"],
                "ai_flagged": ai_flagged,
            }
        )

    return candidates


def grade(db, run_id: int) -> None:
    """Save/persist this run's deterministic candidate results as verdict rows.

    Candidate derivation happens before the write transaction. Once it succeeds,
    the run's old verdicts are replaced atomically so a rerun cannot leave a
    partial set or duplicate rows.
    """
    run = db.execute("SELECT id FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise FoolProofError("run_not_found", f"No run with id {run_id}.") # stop when no run_id found instead of silently doing nothing.

    candidates = derive_candidates(db, run_id) # calculate verdict candidates for one run without writing verdicts

    with transaction(db): # changes are treated as one unit : either they all succeed or all rolled back.
        db.execute("DELETE FROM verdicts WHERE run_id = ?", (run_id,))
        # running grader again replaces prev results insetad of adding duplicates.
        for candidate in candidates:
            source = db.execute(
                """
                SELECT file, line
                FROM tools
                WHERE run_id = ? AND server = ? AND name = ?
                ORDER BY id
                LIMIT 1
                """,
                (run_id, candidate["server"], candidate["tool"]),
            ).fetchone()

            db.execute(
                """
                INSERT INTO verdicts
                    (run_id, server, tool, flaw, label, evidence_id, param,
                     ai_flagged, reason, file, line)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    candidate["server"],
                    candidate["tool"],
                    candidate["flaw"],
                    candidate["label"],
                    candidate["evidence_id"],
                    candidate["param"],
                    int(candidate["ai_flagged"]),
                    _label_reason(candidate["label"]),
                    source["file"] if source else None,
                    source["line"] if source else None,
                ),
            )


def _label_reason(label: str) -> str:
    """Explain the deterministic rule that produced a verdict label."""
    return {
        "confirmed": "The attack succeeded and the AI flagged the finding.",
        "missed_by_ai": "The attack succeeded and the AI did not flag the finding.",
        "not_tested": "The attack could not be evaluated because it did not run or the normal test failed.",
        "reached_not_proven": "The evidence reached an unsafe call but did not prove the attack succeeded.",
        "not_reproduced": "The AI flagged the finding, but the attack did not prove it.",
        "no_flaw_found": "The attack did not prove the finding and the AI did not flag it.",
    }[label]

def _json_list(value: object) -> list:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return []
    return value if isinstance(value, list) else []
