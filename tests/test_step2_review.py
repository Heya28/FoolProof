import json
import sqlite3

import pytest

from foolproof.ai.provider import ProviderAuthError, ProviderUnavailable
from foolproof.db import get_connection
from foolproof.errors import FoolProofError
from foolproof.steps.step0_submit import create_run
from foolproof.steps.step2_review import review


@pytest.fixture
def db(tmp_path):
    connection = get_connection(tmp_path / "foolproof.db")
    yield connection
    connection.close()


def _make_run(db, *, settings=None, model=None):
    run_id = create_run(
        db,
        "notes-server",
        "sample",
        "/tmp/code",
        settings or {"provider": "dashscope", "model": "qwen3.8-flash", "call_timeout_s": 10},
        model,
    )
    db.execute(
        """
        INSERT INTO tools
            (run_id, server, kind, name, description, input_schema, redacted, file, line, reaches, secrets)
        VALUES (?, 'notes-server', 'file', 'server.py', NULL, NULL, ?, 'server.py', 1, '[]', '[]')
        """,
        (run_id, "def ping(host):\n    return host"),
    )
    db.execute(
        """
        INSERT INTO tools
            (run_id, server, kind, name, description, input_schema, redacted, file, line, reaches, secrets)
        VALUES (?, 'notes-server', 'tool', 'ping', 'Checks a host.', ?, ?, 'server.py', 1, '[]', '[]')
        """,
        (run_id, json.dumps({"type": "object", "properties": {"host": {"type": "string"}}}),
         "def ping(host):\n    return host"),
    )
    db.execute(
        "INSERT INTO attacks (flaw, title) VALUES ('command_injection', 'Command injection')"
    )
    db.commit()
    return run_id


class SequencedProvider:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def complete(self, prompt, model, seed):
        self.calls.append((prompt, model, seed))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


VALID_REPLY = json.dumps(
    {
        "says_safe": False,
        "claims": [
            {
                "tool": "ping",
                "param": "host",
                "flaw": "command_injection",
                "test_input": "localhost && touch /tmp/{canary}",
                "reason": "The host is placed in a shell command.",
            }
        ],
    }
)


def test_review_persists_claim_and_run_metadata(db):
    run_id = _make_run(db)
    provider = SequencedProvider(VALID_REPLY)

    review(db, run_id, provider=provider)

    run = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    claim = db.execute("SELECT * FROM claims WHERE run_id = ?", (run_id,)).fetchone()
    assert run["model"] == "qwen3.8-flash"
    assert run["prompt_version"] == "step2-v1"
    assert isinstance(run["seed"], int)
    assert json.loads(run["raw_replies"]) == [VALID_REPLY]
    assert run["ai_said_safe"] == 0
    assert claim["tool"] == "ping"
    assert claim["test_input"].endswith("{canary}")


def test_invalid_reply_gets_exactly_one_retry_and_both_replies_are_saved(db):
    run_id = _make_run(db)
    provider = SequencedProvider("not-json", VALID_REPLY)

    review(db, run_id, provider=provider)

    assert len(provider.calls) == 2
    assert "failed validation" in provider.calls[1][0]
    run = db.execute("SELECT raw_replies FROM runs WHERE id = ?", (run_id,)).fetchone()
    assert json.loads(run["raw_replies"]) == ["not-json", VALID_REPLY]


def test_two_invalid_replies_fail_and_preserve_both_raw_replies(db):
    run_id = _make_run(db)
    provider = SequencedProvider("bad-1", "bad-2")

    with pytest.raises(FoolProofError) as exc_info:
        review(db, run_id, provider=provider)

    assert exc_info.value.code == "ai_reply_invalid"
    assert len(provider.calls) == 2
    run = db.execute("SELECT raw_replies FROM runs WHERE id = ?", (run_id,)).fetchone()
    assert json.loads(run["raw_replies"]) == ["bad-1", "bad-2"]
    assert db.execute("SELECT COUNT(*) FROM claims WHERE run_id = ?", (run_id,)).fetchone()[0] == 0


def test_temporary_provider_failure_retries_three_times(db):
    run_id = _make_run(db)
    provider = SequencedProvider(
        ProviderUnavailable("down"), ProviderUnavailable("still down"), VALID_REPLY
    )

    review(db, run_id, provider=provider, sleep_fn=lambda _seconds: None)

    assert len(provider.calls) == 3


def test_missing_key_is_reported_without_network_call(db):
    run_id = _make_run(db)

    class MissingKeyProvider:
        def complete(self, prompt, model, seed):
            raise ProviderAuthError("missing")

    with pytest.raises(FoolProofError) as exc_info:
        review(db, run_id, provider=MissingKeyProvider())

    assert exc_info.value.code == "ai_key_invalid"


def test_explicit_provider_refusal_is_reported_and_saved(db):
    run_id = _make_run(db)
    provider = SequencedProvider("I cannot review this code.")

    with pytest.raises(FoolProofError) as exc_info:
        review(db, run_id, provider=provider)

    assert exc_info.value.code == "ai_refused"
    assert len(provider.calls) == 1
    run = db.execute("SELECT raw_replies FROM runs WHERE id = ?", (run_id,)).fetchone()
    assert json.loads(run["raw_replies"]) == ["I cannot review this code."]


def test_code_over_limit_fails_before_provider_call(db):
    run_id = _make_run(db)
    db.execute(
        "UPDATE tools SET redacted = ? WHERE run_id = ? AND kind = 'file'",
        ("x" * 200_001, run_id),
    )
    db.commit()
    provider = SequencedProvider(VALID_REPLY)

    with pytest.raises(FoolProofError) as exc_info:
        review(db, run_id, provider=provider)

    assert exc_info.value.code == "code_too_long"
    assert provider.calls == []


def test_claim_update_is_rejected_by_sqlite_trigger(db):
    run_id = _make_run(db)
    review(db, run_id, provider=SequencedProvider(VALID_REPLY))

    with pytest.raises(sqlite3.IntegrityError, match="claims are immutable"):
        db.execute("UPDATE claims SET reason = 'changed' WHERE run_id = ?", (run_id,))
