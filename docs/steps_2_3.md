# FoolProof Steps 2 and 3

This guide documents the contracts for the AI first review (Step 2) and deterministic
test preparation (Step 3). It is updated with each PR so contributors working on later
steps can rely on the same data shapes and boundaries.

## Current status

The provider and prompt contract are implemented. Claim persistence and test generation
are planned for the following PRs.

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

The provider returns text. The next Step 2 PR will validate that text against the
`AIReview` response shape, persist claims, and implement retry behavior.

## Verification commands

Run the focused contract tests:

```text
pytest tests/test_step2_provider_contract.py
```

The full regression suite remains the required check before each PR is raised.
