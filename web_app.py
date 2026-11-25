from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import tempfile
import uuid
from contextlib import closing
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from logmind.analyzer import analyze_entries
from logmind.anomaly_detector import detect_anomalies
from logmind.database import list_history, save_analysis
from logmind.parser import parse_file
from logmind.recommendations import generate_recommendations
from logmind.report import write_report

PROJECT_DIR = Path(__file__).resolve().parent
APP_DIR = PROJECT_DIR / "web"
STATIC_DIR = APP_DIR / "static"
TEMPLATE_DIR = APP_DIR / "templates"
DEFAULT_REPORTS = PROJECT_DIR / "reports"
DEFAULT_DATABASE = DEFAULT_REPORTS / "logmind_history.sqlite3"
MAX_UPLOAD_SIZE = 10 * 1024 * 1024
LOGIN_USERNAME = os.getenv("LOGMIND_USERNAME", "admin")
LOGIN_PASSWORD = os.getenv("LOGMIND_PASSWORD", "admin")
SESSION_SECRET = os.getenv("LOGMIND_SESSION_SECRET", "change-this-session-secret")
SESSION_COOKIE = "logmind_session"

app = FastAPI(title="LogMind AI", version="1.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/sample_logs", StaticFiles(directory=str(PROJECT_DIR / "sample_logs")), name="sample_logs")
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def _create_session(username: str) -> str:
    token = secrets.token_urlsafe(24)
    payload = f"{username}:{token}".encode("utf-8")
    signature = hmac.new(SESSION_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"{payload.decode('utf-8')}:{signature}"


def _valid_session(cookie: str | None) -> bool:
    if not cookie:
        return False
    try:
        payload, signature = cookie.rsplit(":", 1)
        expected = hmac.new(SESSION_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(signature, expected) and payload.startswith(f"{LOGIN_USERNAME}:")
    except (TypeError, ValueError):
        return False


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    public_paths = {"/login", "/logout", "/api/health", "/static", "/docs", "/openapi.json"}
    is_public = path in public_paths or path.startswith("/static/") or path.startswith("/docs/")
    if not is_public and not _valid_session(request.cookies.get(SESSION_COOKIE)):
        if path.startswith("/api/"):
            raise HTTPException(status_code=401, detail="Login required.")
        return RedirectResponse(url="/login", status_code=303)
    return await call_next(request)


def _safe_filename(filename: str) -> str:
    name = Path(filename).name
    return "".join(ch if ch.isalnum() or ch in {"_", ".", "-"} else "_" for ch in name) or "upload.log"


def _analysis_to_api(analysis: dict, report_paths: dict[str, str], record_id: int | None = None) -> dict:
    payload = {
        "id": record_id,
        "source_name": Path(analysis["source"]).name,
        "generated_at": analysis["generated_at"],
        "summary": analysis["summary"],
        "issues": analysis["issues"],
        "rule_flags": analysis["rule_flags"],
        "time_analysis": analysis["time_analysis"],
        "ml": analysis["ml"],
        "recommendations": analysis.get("recommendations", []),
        "report_paths": {key: str(value) for key, value in report_paths.items()},
    }
    return payload


def _execute_analysis(
    log_path: Path,
    report_dir: Path | None = None,
    db_path: Path | None = None,
    source_name: str | None = None,
) -> dict:
    report_dir = report_dir or DEFAULT_REPORTS
    db_path = db_path or DEFAULT_DATABASE
    parsed = parse_file(log_path)
    analysis = analyze_entries(source_name or log_path.name, parsed)
    analysis["ml"] = detect_anomalies(parsed.entries)
    analysis["recommendations"] = generate_recommendations(analysis)

    report_paths: dict[str, str] = {}
    for report_format in ("json", "csv", "txt"):
        report_path = write_report(analysis, report_dir, report_format)
        report_paths[report_format] = str(report_path)

    record_id = save_analysis(db_path, analysis, report_paths["txt"], report_paths)
    return _analysis_to_api(analysis, report_paths, record_id)


def _get_analysis_row(analysis_id: int) -> dict | None:
    with closing(sqlite3.connect(DEFAULT_DATABASE)) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT id, analyzed_at, source_name, report_path, summary_json FROM analyses WHERE id = ?",
            (analysis_id,),
        ).fetchone()
        if row is None:
            return None
        payload = {
            "id": row["id"],
            "analyzed_at": row["analyzed_at"],
            "source_name": row["source_name"],
            "report_path": row["report_path"],
        }
        payload.update(json.loads(row["summary_json"]))
        return payload


def _resolve_report_path(report_path: str | Path, report_format: str) -> Path | None:
    if not report_path:
        return None
    base = Path(report_path)
    if not base.exists():
        return None
    if base.suffix.lower() == f".{report_format.lower()}":
        return base
    return None


def _report_for_analysis(analysis_id: int, report_format: str) -> Path | None:
    row = _get_analysis_row(analysis_id)
    if row is None:
        return None
    report_paths = row.get("report_paths", {})
    path = report_paths.get(report_format) if isinstance(report_paths, dict) else None
    if path:
        candidate = Path(path)
        return candidate if candidate.is_file() else None
    if report_format == "txt":
        return _resolve_report_path(row.get("report_path", ""), report_format)
    return None


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if _valid_session(request.cookies.get(SESSION_COOKIE)):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login", response_class=HTMLResponse)
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    username_valid = hmac.compare_digest(username, LOGIN_USERNAME)
    password_valid = hmac.compare_digest(password, LOGIN_PASSWORD)
    if not (username_valid and password_valid):
        return templates.TemplateResponse(request, "login.html", {"error": "Invalid username or password."}, status_code=401)
    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        SESSION_COOKIE,
        _create_session(username),
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 8,
    )
    return response


@app.post("/logout")
async def logout():
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {})


@app.get("/api/health")
async def health_check():
    return {"status": "ok", "service": "LogMind AI Dashboard", "project": "LogMind AI"}


@app.post("/api/analyze")
async def analyze_file(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file selected.")

    suffix = Path(file.filename).suffix.lower()
    if suffix not in {".log", ".txt"}:
        raise HTTPException(status_code=400, detail="Only .log and .txt files are supported.")

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Log file is empty.")
    if len(content) > MAX_UPLOAD_SIZE:
        raise HTTPException(status_code=413, detail="File is larger than the 10 MB upload limit.")

    safe_name = _safe_filename(file.filename)
    tmp_dir = PROJECT_DIR / "tmp_uploads"
    tmp_dir.mkdir(exist_ok=True)
    temp_path = tmp_dir / f"upload_{uuid.uuid4().hex}_{safe_name}"
    temp_path.write_bytes(content)

    try:
        result = _execute_analysis(temp_path, source_name=file.filename)
        return JSONResponse(content=result)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        if temp_path.exists():
            temp_path.unlink()


@app.get("/api/history")
async def history():
    return list_history(DEFAULT_DATABASE, limit=20)


@app.get("/api/history/{analysis_id}")
async def history_item(analysis_id: int):
    row = _get_analysis_row(analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return row


@app.get("/api/analysis/latest")
async def latest_analysis():
    history_items = list_history(DEFAULT_DATABASE, limit=1)
    if not history_items:
        raise HTTPException(status_code=404, detail="No analysis has been performed yet.")
    return history_items[0]


@app.get("/api/reports/latest/download")
async def latest_report_download(format: str | None = None):
    history_items = list_history(DEFAULT_DATABASE, limit=1)
    if not history_items:
        raise HTTPException(status_code=404, detail="No analysis has been performed yet.")
    requested = (format or "txt").lower()
    if requested not in {"json", "csv", "txt"}:
        raise HTTPException(status_code=400, detail="Unsupported report format.")

    report_path = _report_for_analysis(history_items[0]["id"], requested)
    if report_path is None:
        raise HTTPException(status_code=404, detail="Requested report format not found.")
    return FileResponse(path=str(report_path), media_type="application/octet-stream", filename=report_path.name)


@app.get("/api/reports/{analysis_id}/download")
async def download_report(analysis_id: int, format: str | None = None):
    if _get_analysis_row(analysis_id) is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")

    valid_formats = {"json", "csv", "txt"}
    requested = (format or "txt").lower()
    if requested not in valid_formats:
        raise HTTPException(status_code=400, detail="Unsupported report format.")

    report_path = _report_for_analysis(analysis_id, requested)
    if report_path is None:
        raise HTTPException(status_code=404, detail="Requested report format not found.")
    return FileResponse(path=str(report_path), media_type="application/octet-stream", filename=report_path.name)
