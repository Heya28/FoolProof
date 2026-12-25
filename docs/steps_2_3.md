# FoolProof Steps 2 and 3

This guide documents the contracts for the AI first review (Step 2) and deterministic
test preparation (Step 3). It is updated with each PR so contributors working on later
steps can rely on the same data shapes and boundaries.

For the complete Windows/Ollama/Docker smoke-test procedure, see
[`docs/smoke_steps_2_3.md`](smoke_steps_2_3.md).

## Current status

The provider and prompt contract, Step 2 review, immutable claim persistence, and
Step 3 test generation are implemented. This PR adds limits, sample fixtures, and
database validation for the complete Step 2/3 boundary.

## Provider configuration

The default provider is DashScope's OpenAI-compatible API in the Singapore Model Studio
region. The default model is `qwen3.8-flash`; the API key is read from
`DASHSCOPE_API_KEY` and is never stored in SQLite.

India is the user's operating location. It is not the provider region. The Singapore
endpoint is used for the free-quota setup:

```text
https://dashscope-intl.aliyuncs.com/compatible-mode/v1
```

Tests use a fake provider and do not make network calls. A generic OpenAI-compatible
provider can use `FOOLPROOF_AI_BASE_URL` and `FOOLPROOF_AI_API_KEY`.

### Local Ollama development provider

For a local smoke test, install and start Ollama, then download a Qwen model:

```powershell
ollama list
ollama pull qwen3:8b
```

Submit with the exact model tag shown by `ollama list`:

```powershell
foolproof submit samples/notes-server --provider ollama --model qwen3:8b --wait
```

The `ollama` provider uses `http://127.0.0.1:11434/v1`, sends no credential, and does
not incur cloud usage. The model must already be installed and the Ollama application
or server must be running. This is a local integration smoke test, not a test of
DashScope authentication or Singapore free-quota availability.

The CLI and HTTP API accept an explicit provider so the DashScope default remains
unchanged. A live DashScope smoke test is a separate, opt-in check using
`DASHSCOPE_API_KEY`.

`ai_timeout_s` controls provider calls separately from `call_timeout_s`, which controls
the submitted server sandbox. It defaults to 60 seconds so a local model has time to
load and return the structured review.

## Step 2 prompt boundary

The prompt receives:

- redacted source code
- tool name, kind, description, and input schema
- flaw names only

It must not receive real source, secrets, attack payloads, success checks, reachability
information, or sandbox evidence. The prompt version is `step2-v1`.

The provider returns text. Step 2 validates that text against the `AIReview` response
shape, persists claims, and implements retry behavior. The review stores every raw
response, the model, prompt version, seed, and overall answer. Claims are protected by
a database trigger after insertion.

## Step 2 retry and failure behavior

- Invalid JSON or schema: one retry with the validation error.
- Temporary provider failure or rate limit: up to three attempts with backoff.
- Missing or rejected key: `ai_key_invalid`.
- Explicit refusal to review: `ai_refused`.
- Two invalid replies: `ai_reply_invalid`.
- Provider unavailable after retries: `ai_unavailable`.
- Redacted code over 200,000 characters: `code_too_long`.

The worker records Step 2 as step 2 after `review()` succeeds. A failed Step 2 keeps
the raw replies that were received so the failure can be diagnosed without exposing
the API key.

## Verification commands

Run the focused contract tests:

```text
pytest tests/test_step2_provider_contract.py
```

The full regression suite remains the required check before each PR is raised.

## Step 3 test planner

`prepare(db, run_id)` reads tools, claims, attacks, and run settings. It writes tests
and skipped evidence only; it never runs the user's code or calls an AI provider.

Tests are planned in this order: normal tool calls, unique testable AI claims, library
payloads for string parameters, and hard-coded-secret checks. Every row gets a unique
canary and fake secret. AI claims that cannot be exercised remain visible as skipped
tests with a reason code such as `target_not_found`, `unknown_flaw`, `no_marker`, or
`unsupported_input`. If an AI input exactly matches a library payload, the AI-origin
test is kept once and the duplicate library row is omitted. Fixed-choice inputs use
the first allowed choice as their normal value.

Run the focused planner tests with:

```text
pytest tests/test_step3_prepare.py
```

The sample fixture and database checker can validate the prepared state without Docker
or a live provider:

```text
python tools/make_sample_db.py --before 3 --db step3_fixture.db
python tools/check_db.py step3_fixture.db --step 3
```

`max_tests` keeps normal rows first, then AI rows, then library rows. Rows beyond the
limit remain in `tests` with skipped evidence and reason code `test_limit`. Running
Step 3 again deletes its previous tests and skipped evidence in the same transaction
before writing the replacement plan.
