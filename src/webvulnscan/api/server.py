"""FastAPI REST interface for scan orchestration."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field

from webvulnscan.config.settings import load_config
from webvulnscan.core.engine import ScanEngine
from webvulnscan.core.target import validate_target
from webvulnscan.reporters.manager import ReportManager

app = FastAPI(
    title="WebVulnScan API",
    description="Authorized web vulnerability scanning API",
    version="1.0.0",
)

_scans: dict[str, dict[str, Any]] = {}


class ScanRequest(BaseModel):
    target: str = Field(..., description="URL or domain to scan")
    formats: list[str] = Field(default_factory=lambda: ["json", "html"])


class ScanStatus(BaseModel):
    scan_id: str
    status: str
    progress: float = 0.0
    message: str = ""


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "webvulnscan"}


def _run_scan_task(scan_id: str, target_url: str, formats: list[str]) -> None:
    cfg = load_config()
    target = validate_target(target_url)
    state = _scans[scan_id]

    def progress(msg: str, pct: float) -> None:
        state["progress"] = pct
        state["message"] = msg

    try:
        state["status"] = "running"
        engine = ScanEngine(cfg, progress_callback=progress)
        result = asyncio.run(engine.run_scan([target]))
        paths = ReportManager(cfg).save(result, formats)
        state["status"] = "completed"
        state["progress"] = 100
        state["result"] = result.model_dump(mode="json")
        state["reports"] = paths
    except Exception as exc:
        state["status"] = "failed"
        state["message"] = str(exc)


@app.post("/scan", response_model=ScanStatus)
async def start_scan(req: ScanRequest, background_tasks: BackgroundTasks) -> ScanStatus:
    try:
        validate_target(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    import uuid

    scan_id = str(uuid.uuid4())
    _scans[scan_id] = {
        "status": "queued",
        "progress": 0,
        "message": "Queued",
        "target": req.target,
    }
    background_tasks.add_task(_run_scan_task, scan_id, req.target, req.formats)
    return ScanStatus(scan_id=scan_id, status="queued")


@app.get("/scan/{scan_id}")
def get_scan(scan_id: str) -> dict[str, Any]:
    if scan_id not in _scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _scans[scan_id]
