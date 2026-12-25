-- FoolProof schema v1.
--
-- `runs` and `tools` are owned by Steps 0/1 and are fully specified here. The remaining
-- seven tables are created with exactly the columns the spec lists, as placeholders for
-- whoever implements Steps 2-7 - no extra CHECK/trigger business logic is guessed for them
-- here (e.g. claims immutability, the six verdict labels).

CREATE TABLE runs (
  id INTEGER PRIMARY KEY,
  started TEXT NOT NULL,
  model TEXT,
  server TEXT NOT NULL,
  source TEXT NOT NULL,
  code_dir TEXT NOT NULL,
  settings TEXT NOT NULL,
  launch TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'done', 'failed')),
  step INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  error TEXT,
  prompt_version TEXT,
  seed INTEGER,
  raw_replies TEXT,
  ai_said_safe INTEGER
);

CREATE TABLE tools (
  id INTEGER PRIMARY KEY,
  run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
  server TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('tool', 'resource', 'prompt', 'file')),
  name TEXT NOT NULL,
  description TEXT,
  input_schema TEXT,
  source TEXT,
  redacted TEXT,
  listed INTEGER NOT NULL DEFAULT 1,
  file TEXT,
  line INTEGER,
  reaches TEXT,
  secrets TEXT,
  UNIQUE (run_id, server, name)
);

CREATE INDEX idx_tools_run_id ON tools (run_id);

-- Placeholder tables for Steps 2-7. Columns match the spec's Database table verbatim.

CREATE TABLE attacks (
  id INTEGER PRIMARY KEY,
  flaw TEXT,
  cwe TEXT,
  payload TEXT,
  title TEXT,
  check_type TEXT,
  check_value TEXT,
  reached_rule TEXT
);

CREATE TABLE claims (
  id INTEGER PRIMARY KEY,
  run_id INTEGER REFERENCES runs (id) ON DELETE CASCADE,
  server TEXT,
  tool TEXT,
  param TEXT,
  flaw TEXT,
  test_input TEXT,
  reason TEXT
);

CREATE TABLE tests (
  id INTEGER PRIMARY KEY,
  run_id INTEGER REFERENCES runs (id) ON DELETE CASCADE,
  server TEXT,
  tool TEXT,
  param TEXT,
  input TEXT,
  flaw TEXT,
  origin TEXT,
  args TEXT,
  canary TEXT,
  secret TEXT
);

CREATE TABLE evidence (
  id INTEGER PRIMARY KEY,
  test_id INTEGER REFERENCES tests (id) ON DELETE CASCADE,
  status TEXT,
  output TEXT,
  error TEXT,
  reason_code TEXT,
  files_found TEXT,
  calls TEXT,
  duration_ms INTEGER
);

CREATE TABLE verdicts (
  id INTEGER PRIMARY KEY,
  run_id INTEGER REFERENCES runs (id) ON DELETE CASCADE,
  server TEXT,
  tool TEXT,
  flaw TEXT,
  label TEXT,
  evidence_id INTEGER REFERENCES evidence (id),
  param TEXT,
  ai_flagged INTEGER,
  reason TEXT,
  file TEXT,
  line INTEGER
);

CREATE TABLE truth (
  server TEXT NOT NULL,
  tool TEXT NOT NULL,
  flaw TEXT NOT NULL,
  param TEXT,
  PRIMARY KEY (server, tool, flaw, param)
);

CREATE TABLE explanations (
  id INTEGER PRIMARY KEY,
  verdict_id INTEGER REFERENCES verdicts (id) ON DELETE CASCADE,
  meaning TEXT,
  fix_steps TEXT,
  from_ai INTEGER
);
