# Steps 2–3 local smoke-test runbook

This runbook records the reproducible local checks for the Step 2 provider boundary
and the Step 3 deterministic planner. It deliberately separates external setup from
the database assertions so a failure can be classified instead of guessed at.

## 1. Prepare the Python environment

Run these commands from the repository root. A virtual environment is preferred so
FoolProof's dependencies do not change unrelated Python projects.

```powershell
python -m pip install -e ".[dev]"
```

The `mcp` package is needed by the sample server during Step 1 discovery. If it is
missing, the run fails before the AI provider is called.

## 2. Prepare the sandbox

Start Docker Desktop with its WSL 2 backend. Verify the engine, not just the desktop
window:

```powershell
docker info
docker run --rm hello-world
```

`docker info` must contain a `Server` section. The hello-world output proves that the
client can contact the daemon, pull an image, and start a container. FoolProof needs
this because Step 1 launches the submitted server in a fresh sandbox.

## 3. Prepare Ollama (local provider)

Ollama is optional and does not need an API key. Start the Ollama application, then
list the installed models:

```powershell
ollama list
```

Use the exact model tag printed by that command. Confirm the OpenAI-compatible local
endpoint before running FoolProof:

```powershell
curl.exe http://127.0.0.1:11434/v1/models
```

The IPv4 loopback address is intentional. It avoids Windows `localhost` resolution
differences. The Ollama provider sends no credential and does not consume cloud quota.

## 4. Run the live Step 2 smoke test

From the repository root:

```powershell
python -m foolproof.cli submit samples/notes-server --provider ollama --model qwen2.5:3b --wait
python tools/check_db.py foolproof.db --step 2
```

The first command runs Step 1 discovery and then Step 2 review. A successful result
has `status: done`, `step: 2`, and no error. The checker confirms that the model,
prompt version, seed, raw replies, safety answer, and validated claims were persisted.

`ai_timeout_s` is separate from the server sandbox's `call_timeout_s` and defaults to
60 seconds. This gives a local model time to load and produce a long structured reply.

### Step 2 result interpretation

- `ai_unavailable`: the endpoint could not be reached or the provider timed out.
- `ai_reply_invalid`: the provider replied, but both replies failed the strict JSON
  contract.
- `ai_refused`: the provider explicitly refused the review.
- `step: 2` plus `OK: step 2 passes`: the local provider boundary and persistence
  contract passed.

`runs.raw_replies` preserves every attempt. `claims` contains only claims from the
accepted reply. Therefore, a first reply may contain claims while the retry is valid
but empty; in that case the persisted claims table is correctly empty.

## 5. Run the deterministic Step 3 check

Step 3 does not call Ollama or Docker. The fixture builder creates representative
Step 1 and Step 2 rows, then invokes the deterministic planner. It replaces the target
database, so use a separate fixture path rather than the live `foolproof.db`:

```powershell
python tools/make_sample_db.py --before 3 --db step3_fixture.db
python tools/check_db.py step3_fixture.db --step 3
```

The expected sample counts are 4 normal, 3 AI, and 21 library tests (28 total). One
invented target is represented by skipped evidence with reason code `target_not_found`.
Each test has complete JSON arguments and a unique canary/fake secret. The planner
has generated rows only; it has not executed an attack.

## 6. Inspect the stored data

For Step 2, inspect `foolproof.db` fields `runs.raw_replies`, `runs.ai_said_safe`, and
the `claims` rows. For Step 3, inspect `step3_fixture.db` fields `tests.origin`,
`tests.args`, `tests.canary`, `tests.secret`, and skipped `evidence.reason_code`.

Do not paste API keys, source secrets, or unredacted code into an issue or pull request.
Terminal output should be limited to model names, statuses, counts, and safe test rows.

## 7. What this smoke test does not prove

The Ollama run proves the local provider contract. It does not prove DashScope
authentication, Singapore quota, or hosted-model behavior. A DashScope smoke test is a
separate manual check using `DASHSCOPE_API_KEY`. The Step 3 fixture proves deterministic
planning rules; it is intentionally independent of live model output.
