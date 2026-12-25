# FoolProof Steps 2 and 3

This guide documents the contracts for the AI first review (Step 2) and deterministic
test preparation (Step 3). It is updated with each PR so contributors working on later
steps can rely on the same data shapes and boundaries.

## Current status

The provider and prompt contract are implemented. Step 2 review and claim persistence
are implemented in the next PR slice; deterministic Step 3 test generation follows.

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
