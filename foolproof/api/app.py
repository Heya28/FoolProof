"""FastAPI app for Step 0, bound to localhost only - v1 has no accounts.

Routes map straight onto steps/step0_submit.py's functions; this module is just the HTTP
shape (status codes, multipart parsing) around them.
"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse

from ..db import get_connection
from ..errors import FoolProofError
from ..steps.step0_submit import delete_run, get_run_status, recover_interrupted_runs, submit_audit

DB_PATH = Path("foolproof.db")

app = FastAPI()


@app.on_event("startup")
def _on_startup() -> None:
    db = get_connection(DB_PATH)
    recover_interrupted_runs(db)
    db.close()


def _db():
    return get_connection(DB_PATH)


@app.exception_handler(FoolProofError)
def _foolproof_error_handler(_request, exc: FoolProofError):
    status = 404 if exc.code == "run_not_found" else 400
    return JSONResponse(status_code=status, content=exc.to_dict())


@app.post("/api/audits", status_code=202)
async def create_audit(
    file: UploadFile | None = File(default=None),
    git_url: str | None = Form(default=None),
    start_command: str | None = Form(default=None),
    sample_inputs: str | None = Form(default=None),
    model: str | None = Form(default=None),
    provider: str | None = Form(default=None),
):
    db = _db()
    try:
        tmp_zip = None
        if file is not None:
            tmp_zip = Path(f"/tmp/foolproof-upload-{file.filename}")
            tmp_zip.write_bytes(await file.read())

        parsed_inputs = json.loads(sample_inputs) if sample_inputs else None
        result = submit_audit(
            db,
            file=tmp_zip,
            git_url=git_url,
            start_command=start_command,
            sample_inputs=parsed_inputs,
            model=model,
            provider=provider,
        )
        return result
    except json.JSONDecodeError as exc:
        raise FoolProofError("invalid_settings", "sample_inputs is not valid JSON.") from exc
    finally:
        db.close()


@app.get("/api/audits/{run_id}")
def read_audit_status(run_id: int):
    db = _db()
    try:
        return get_run_status(db, run_id)
    finally:
        db.close()


@app.get("/api/audits/{run_id}/report")
def read_audit_report(run_id: int):
    db = _db()
    try:
        status = get_run_status(db, run_id)
        if status["status"] != "done":
            raise HTTPException(status_code=409, detail={"error": "not_ready"})
        report_path = Path(f"runs/{run_id}/report.html")
        if not report_path.exists():
            raise HTTPException(status_code=409, detail={"error": "not_ready"})
        return FileResponse(report_path)
    finally:
        db.close()


@app.delete("/api/audits/{run_id}", status_code=204)
def remove_audit(run_id: int):
    db = _db()
    try:
        delete_run(db, run_id)
    finally:
        db.close()
