"""Scan endpoints: create, get, stop."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..config import get_settings
from ..core.pipeline import run_pipeline
from ..core.task_queue import task_runner
from ..database import Scan, get_db

router = APIRouter(prefix="/api/scan", tags=["scans"])
_settings = get_settings()


class ScanRequest(BaseModel):
    target: str = Field(..., description="Domain or IP to scan", examples=["example.com"])
    profile: str = Field(default="quick", description="stealth|quick|aggressive")


class ScanResponse(BaseModel):
    id: str
    target: str
    profile: str
    status: str
    message: str


@router.post("", response_model=ScanResponse)
async def create_scan(req: ScanRequest, db=Depends(get_db)) -> ScanResponse:
    """Create a scan and start the pipeline in the background."""
    scan = Scan(target=req.target, profile=req.profile, status="pending")
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    # Start the pipeline as a background task.
    task_runner.start(scan.id, run_pipeline(scan.id))
    return ScanResponse(
        id=scan.id,
        target=scan.target,
        profile=scan.profile,
        status=scan.status,
        message="Scan started",
    )


@router.get("/{scan_id}", response_model=dict)
async def get_scan(scan_id: str, db=Depends(get_db)) -> dict:
    """Return the current state of a scan."""
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    d = scan.to_dict()
    d["running"] = task_runner.is_running(scan_id)
    return d


@router.post("/{scan_id}/stop")
async def stop_scan(scan_id: str, db=Depends(get_db)) -> dict:
    """Request that a running scan be stopped."""
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    cancelled = task_runner.cancel(scan_id)
    if not cancelled and scan.status == "running":
        scan.status = "stopped"
        await db.commit()
    return {"id": scan_id, "cancelled": cancelled, "status": scan.status}


@router.get("")
async def list_scans(db=Depends(get_db)) -> list[dict]:
    """List all scans (newest first)."""
    from sqlalchemy import select

    rows = await db.execute(select(Scan).order_by(Scan.created_at.desc()).limit(200))
    return [s.to_dict() for s in rows.scalars().all()]
