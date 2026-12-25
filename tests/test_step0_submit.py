import json
import zipfile

import pytest

from foolproof.api import uploads
from foolproof.api.git_fetch import clone_repo
from foolproof.db import get_connection
from foolproof.errors import FoolProofError
from foolproof.steps import step0_submit


@pytest.fixture(autouse=True)
def no_background_worker(monkeypatch):
    """Step 0 is tested in isolation - the background worker (which drives Step 1 and
    needs Docker/pip/network) is stubbed out so these tests stay hermetic and fast."""
    monkeypatch.setattr(step0_submit, "_start_worker", lambda db, run_id: None)


@pytest.fixture(autouse=True)
def isolated_runs_root(tmp_path, monkeypatch):
    """submit_audit() writes real run folders under RUNS_ROOT - point it at a tmp dir so
    tests don't leave `runs/1/`, `runs/2/`, ... behind in the actual repo checkout."""
    monkeypatch.setattr(step0_submit, "RUNS_ROOT", tmp_path / "runs")


@pytest.fixture
def db(tmp_path):
    conn = get_connection(tmp_path / "foolproof.db")
    yield conn
    conn.close()


def _make_zip(path, files: dict[str, str]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)


# --- derive_server_name --------------------------------------------------------------


def test_derive_server_name_from_local_folder(tmp_path):
    folder = tmp_path / "my-server"
    folder.mkdir()
    assert step0_submit.derive_server_name(str(folder)) == "my-server"


def test_derive_server_name_from_git_url():
    assert step0_submit.derive_server_name("https://github.com/org/cool-mcp-server.git") == "cool-mcp-server"


# --- copy_code_safely / read_env_var_names --------------------------------------------


def test_copy_code_safely_excludes_env_and_pycache(tmp_path):
    src = tmp_path / "src"
    (src / "__pycache__").mkdir(parents=True)
    (src / "__pycache__" / "x.pyc").write_text("junk")
    (src / ".env").write_text("SECRET=realvalue")
    (src / "server.py").write_text("print('hi')")

    dest = tmp_path / "dest"
    step0_submit.copy_code_safely(src, dest)

    assert (dest / "server.py").exists()
    assert not (dest / ".env").exists()
    assert not (dest / "__pycache__").exists()


def test_read_env_var_names_never_exposes_values(tmp_path):
    (tmp_path / ".env").write_text("API_KEY=supersecretvalue\nPORT=1234\n")
    names = step0_submit.read_env_var_names(tmp_path)
    assert set(names) == {"API_KEY", "PORT"}
    # the raw .env text is gone from the return value entirely - only keys came back
    assert "supersecretvalue" not in json.dumps(names)


# --- parse_settings --------------------------------------------------------------------


def test_parse_settings_fills_defaults_when_missing():
    settings = step0_submit.parse_settings(None)
    assert settings["call_timeout_s"] == 10
    assert settings["ai_timeout_s"] == 60
    assert settings["max_tests"] == 500


def test_parse_settings_accepts_explicit_provider():
    settings = step0_submit.parse_settings({"provider": "ollama"})

    assert settings["provider"] == "ollama"


def test_parse_settings_rejects_invalid_json():
    with pytest.raises(FoolProofError) as exc_info:
        step0_submit.parse_settings("{not valid json")
    assert exc_info.value.code == "invalid_settings"


def test_parse_settings_drops_unknown_sample_input_tool():
    settings = step0_submit.parse_settings(
        {"sample_inputs": {"ping": {"host": "x"}, "nope": {"a": 1}}},
        known_tools={"ping"},
    )
    assert "nope" not in settings["sample_inputs"]
    assert "ping" in settings["sample_inputs"]


# --- extract_zip_safely -----------------------------------------------------------------


def test_zip_with_path_traversal_is_rejected(tmp_path):
    zip_path = tmp_path / "evil.zip"
    _make_zip(zip_path, {"../../etc/passwd": "pwned"})
    with pytest.raises(FoolProofError) as exc_info:
        uploads.extract_zip_safely(zip_path, tmp_path / "dest")
    assert exc_info.value.code == "unsafe_archive"


def test_zip_with_no_python_files_is_rejected(tmp_path):
    zip_path = tmp_path / "no_py.zip"
    _make_zip(zip_path, {"readme.txt": "hello"})
    with pytest.raises(FoolProofError) as exc_info:
        uploads.extract_zip_safely(zip_path, tmp_path / "dest")
    assert exc_info.value.code == "no_python_code"


def test_valid_zip_extracts_cleanly(tmp_path):
    zip_path = tmp_path / "ok.zip"
    _make_zip(zip_path, {"server.py": "print('hi')"})
    dest = tmp_path / "dest"
    uploads.extract_zip_safely(zip_path, dest)
    assert (dest / "server.py").exists()


def test_not_a_zip_file_is_rejected(tmp_path):
    bad = tmp_path / "not_a_zip.zip"
    bad.write_text("this is not a zip")
    with pytest.raises(FoolProofError) as exc_info:
        uploads.extract_zip_safely(bad, tmp_path / "dest")
    assert exc_info.value.code == "invalid_archive"


# --- validate_source ---------------------------------------------------------------------


def test_validate_source_requires_exactly_one():
    with pytest.raises(FoolProofError) as exc_info:
        uploads.validate_source(None, None)
    assert exc_info.value.code == "one_source_needed"

    with pytest.raises(FoolProofError):
        uploads.validate_source("file.zip", "https://example.com/repo.git")

    assert uploads.validate_source("file.zip", None) == "zip"
    assert uploads.validate_source(None, "https://example.com/repo.git") == "git"


# --- git_fetch: https-only -----------------------------------------------------------------


def test_clone_rejects_non_https_url(tmp_path):
    with pytest.raises(FoolProofError) as exc_info:
        clone_repo("git@github.com:org/repo.git", tmp_path / "dest")
    assert exc_info.value.code == "git_failed"


# --- submit_audit end-to-end (local folder path, no network/docker) ------------------------


def test_submit_audit_with_local_folder_creates_pending_run(db, tmp_path):
    folder = tmp_path / "server"
    folder.mkdir()
    (folder / "server.py").write_text("print('hi')")

    result = step0_submit.submit_audit(db, local_folder=str(folder))

    assert result["status"] == "pending"
    assert result["step"] == 0
    assert result["error"] is None

    status = step0_submit.get_run_status(db, result["run_id"])
    assert status["status"] == "pending"


def test_submit_audit_requires_exactly_one_source(db):
    with pytest.raises(FoolProofError) as exc_info:
        step0_submit.submit_audit(db)
    assert exc_info.value.code == "one_source_needed"


def test_get_run_status_unknown_run_id_raises(db):
    with pytest.raises(FoolProofError) as exc_info:
        step0_submit.get_run_status(db, 9999)
    assert exc_info.value.code == "run_not_found"


def test_duplicate_upload_starts_a_new_run(db, tmp_path):
    folder = tmp_path / "server"
    folder.mkdir()
    (folder / "server.py").write_text("print('hi')")

    first = step0_submit.submit_audit(db, local_folder=str(folder))
    second = step0_submit.submit_audit(db, local_folder=str(folder))
    assert first["run_id"] != second["run_id"]


# --- run_worker: source clearing, failure handling -----------------------------------------


def test_run_worker_clears_tools_source_once_the_run_ends(db, monkeypatch):
    """`tools.source` can hold a real secret while a run is in progress - run_worker must
    scrub it once the run reaches a terminal state, pass or fail."""
    run_id = step0_submit.create_run(db, "srv", "./srv", "/tmp/srv", {}, None)
    db.execute(
        "INSERT INTO tools (run_id, server, kind, name, source) VALUES (?, 'srv', 'tool', 't', 'REAL_SECRET')",
        (run_id,),
    )
    db.commit()

    def _fake_step(_db, _run_id):
        pass  # succeeds without touching anything

    monkeypatch.setitem(step0_submit._STEP_FUNCTIONS, 1, _fake_step)
    step0_submit.run_worker(db, run_id)

    row = db.execute("SELECT source FROM tools WHERE run_id = ?", (run_id,)).fetchone()
    assert row["source"] is None
    status = step0_submit.get_run_status(db, run_id)
    assert status["status"] == "done"


def test_run_worker_marks_failed_and_still_clears_source_on_error(db, monkeypatch):
    run_id = step0_submit.create_run(db, "srv", "./srv", "/tmp/srv", {}, None)
    db.execute(
        "INSERT INTO tools (run_id, server, kind, name, source) VALUES (?, 'srv', 'tool', 't', 'REAL_SECRET')",
        (run_id,),
    )
    db.commit()

    def _failing_step(_db, _run_id):
        raise FoolProofError("server_did_not_start", "boom")

    monkeypatch.setitem(step0_submit._STEP_FUNCTIONS, 1, _failing_step)
    step0_submit.run_worker(db, run_id)

    status = step0_submit.get_run_status(db, run_id)
    assert status["status"] == "failed"
    assert status["error"]["code"] == "server_did_not_start"

    row = db.execute("SELECT source FROM tools WHERE run_id = ?", (run_id,)).fetchone()
    assert row["source"] is None
