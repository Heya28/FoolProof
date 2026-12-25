"""Step 2: ask an AI for its first security review and persist it unchanged."""
from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Mapping

from ..ai.prompts import PROMPT_VERSION, build_review_prompt
from ..ai.provider import (
    OpenAICompatibleProvider,
    Provider,
    ProviderAuthError,
    ProviderError,
    ProviderUnavailable,
    resolve_provider_config,
)
from ..db import transaction
from ..errors import FoolProofError
from ..models import DEFAULT_SETTINGS


MAX_REVIEW_CODE_CHARS = 200_000
MAX_CLAIMS = 200
MAX_PROVIDER_ATTEMPTS = 3


class InvalidReview(ValueError):
    """The provider returned JSON that does not match the AIReview contract."""


class RefusedReview(ValueError):
    """The provider explicitly refused to review the supplied code."""


def review(
    db,
    run_id: int,
    *,
    provider: Provider | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> None:
    """Run the Step 2 review and save its first answer in one transaction."""

    run = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if run is None:
        raise FoolProofError("run_not_found", f"No run with id {run_id}.")

    settings = {**DEFAULT_SETTINGS, **json.loads(run["settings"])}
    rows = db.execute(
        """
        SELECT kind, name, description, input_schema, redacted, file, line
        FROM tools WHERE run_id = ? ORDER BY id
        """,
        (run_id,),
    ).fetchall()
    redacted_code = _redacted_code(rows)
    if len(redacted_code) > MAX_REVIEW_CODE_CHARS:
        raise FoolProofError(
            "code_too_long",
            f"The redacted code is over the Step 2 limit of {MAX_REVIEW_CODE_CHARS} characters.",
        )

    tool_rows = [_prompt_tool(row) for row in rows if row["kind"] != "file"]
    flaws = [row["flaw"] for row in db.execute("SELECT DISTINCT flaw FROM attacks WHERE flaw IS NOT NULL ORDER BY flaw")]
    prompt = build_review_prompt(redacted_code, tool_rows, flaws)
    model = run["model"] or settings.get("model")
    if not model:
        model = DEFAULT_SETTINGS["model"]
    seed = run["seed"] if run["seed"] is not None else secrets.randbelow(2**31)
    selected_provider = provider or _make_provider(settings)
    raw_replies: list[str] = []

    try:
        first_reply = _complete_with_retries(selected_provider, prompt, model, seed, sleep_fn)
    except ProviderAuthError as exc:
        _save_attempt_metadata(db, run_id, model, seed, raw_replies)
        raise FoolProofError("ai_key_invalid", str(exc)) from exc
    except (ProviderUnavailable, ProviderError) as exc:
        _save_attempt_metadata(db, run_id, model, seed, raw_replies)
        raise FoolProofError("ai_unavailable", str(exc)) from exc

    raw_replies.append(first_reply)
    if _is_refusal(first_reply):
        _save_attempt_metadata(db, run_id, model, seed, raw_replies)
        raise FoolProofError("ai_refused", "The AI provider refused to review the code.")
    try:
        parsed = _validate_review(first_reply)
    except InvalidReview as first_error:
        retry_prompt = (
            f"{prompt}\n\nYour previous reply failed validation: {first_error}. "
            "Return corrected JSON only, with no markdown or explanation."
        )
        try:
            retry_reply = _complete_with_retries(selected_provider, retry_prompt, model, seed, sleep_fn)
        except ProviderAuthError as exc:
            _save_attempt_metadata(db, run_id, model, seed, raw_replies)
            raise FoolProofError("ai_key_invalid", str(exc)) from exc
        except (ProviderUnavailable, ProviderError) as exc:
            _save_attempt_metadata(db, run_id, model, seed, raw_replies)
            raise FoolProofError("ai_unavailable", str(exc)) from exc
        raw_replies.append(retry_reply)
        if _is_refusal(retry_reply):
            _save_attempt_metadata(db, run_id, model, seed, raw_replies)
            raise FoolProofError("ai_refused", "The AI provider refused to review the code.")
        try:
            parsed = _validate_review(retry_reply)
        except InvalidReview as second_error:
            _save_attempt_metadata(db, run_id, model, seed, raw_replies)
            raise FoolProofError("ai_reply_invalid", str(second_error)) from second_error

    with transaction(db):
        _save_run_metadata(db, run_id, model, seed, raw_replies, parsed["says_safe"])
        for claim in parsed["claims"]:
            db.execute(
                """
                INSERT INTO claims (run_id, server, tool, param, flaw, test_input, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    run["server"],
                    claim["tool"],
                    claim["param"],
                    claim["flaw"],
                    claim["test_input"],
                    claim["reason"],
                ),
            )


def _make_provider(settings: Mapping[str, object]) -> Provider:
    try:
        config = resolve_provider_config(settings)
    except ValueError as exc:
        raise FoolProofError("ai_unavailable", str(exc)) from exc
    # Local models may need more time to load and produce a long structured review.
    # Keep this separate from call_timeout_s, which controls the user's server sandbox.
    timeout_s = int(settings.get("ai_timeout_s", settings.get("call_timeout_s", 10)))
    return OpenAICompatibleProvider(config, timeout_s=timeout_s)


def _complete_with_retries(
    provider: Provider,
    prompt: str,
    model: str,
    seed: int,
    sleep_fn: Callable[[float], None],
) -> str:
    for attempt in range(1, MAX_PROVIDER_ATTEMPTS + 1):
        try:
            return provider.complete(prompt, model, seed)
        except ProviderUnavailable:
            if attempt == MAX_PROVIDER_ATTEMPTS:
                raise
            sleep_fn(float(2 ** (attempt - 1)))
    raise AssertionError("provider retry loop did not return or raise")


def _validate_review(raw_reply: str) -> dict:
    try:
        value = json.loads(raw_reply)
    except (TypeError, json.JSONDecodeError) as exc:
        raise InvalidReview("reply is not valid JSON") from exc
    if not isinstance(value, dict) or set(value) != {"says_safe", "claims"}:
        raise InvalidReview("reply must contain exactly says_safe and claims")
    if type(value["says_safe"]) is not bool:
        raise InvalidReview("says_safe must be a boolean")
    claims = value["claims"]
    if not isinstance(claims, list) or len(claims) > MAX_CLAIMS:
        raise InvalidReview(f"claims must be a list with at most {MAX_CLAIMS} items")

    required = {"tool", "param", "flaw", "test_input", "reason"}
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != required:
            raise InvalidReview("each claim must contain exactly the five claim fields")
        if any(not isinstance(claim[field], str) for field in required):
            raise InvalidReview("all claim fields must be strings")
        if not claim["tool"] or not claim["param"] or not claim["flaw"] or not claim["reason"]:
            raise InvalidReview("tool, param, flaw, and reason cannot be empty")
    return value


def _is_refusal(raw_reply: str) -> bool:
    """Recognize plain-text refusals without scanning valid JSON claim content."""

    text = raw_reply.strip().lower()
    if text.startswith("{"):
        return False
    return any(
        marker in text
        for marker in (
            "i can't review",
            "i cannot review",
            "i am unable to review",
            "i'm unable to review",
            "i cannot help with this review",
        )
    )


def _prompt_tool(row) -> dict:
    schema = row["input_schema"]
    if isinstance(schema, str):
        try:
            schema = json.loads(schema)
        except json.JSONDecodeError:
            schema = None
    return {
        "name": row["name"],
        "kind": row["kind"],
        "description": row["description"],
        "input_schema": schema,
    }


def _redacted_code(rows) -> str:
    source_rows = [row for row in rows if row["kind"] == "file" and row["redacted"]]
    if not source_rows:
        source_rows = [row for row in rows if row["redacted"]]
    seen: set[tuple[str | None, str]] = set()
    sections = []
    for row in source_rows:
        key = (row["file"], row["redacted"])
        if key in seen:
            continue
        seen.add(key)
        label = row["file"] or row["name"] or "unknown"
        sections.append(f"# File: {label}\n{row['redacted']}")
    return "\n\n".join(sections)


def _save_attempt_metadata(db, run_id: int, model: str, seed: int, raw_replies: list[str]) -> None:
    with transaction(db):
        _save_run_metadata(db, run_id, model, seed, raw_replies, None)


def _save_run_metadata(db, run_id: int, model: str, seed: int, raw_replies: list[str], says_safe: bool | None) -> None:
    db.execute(
        """
        UPDATE runs SET model = ?, prompt_version = ?, seed = ?, raw_replies = ?,
                       ai_said_safe = COALESCE(?, ai_said_safe)
        WHERE id = ?
        """,
        (model, PROMPT_VERSION, seed, json.dumps(raw_replies), None if says_safe is None else int(says_safe), run_id),
    )
