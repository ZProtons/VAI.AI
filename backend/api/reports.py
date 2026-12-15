"""Report endpoints: list reports for a scan, fetch generated report."""
from __future__ import annotations

import os

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, JSONResponse

from ..config import get_settings
from ..core.reports import generate_report
from ..database import Report, Scan, get_db

router = APIRouter(prefix="/api/reports", tags=["reports"])
_settings = get_settings()


@router.get("/{scan_id}")
async def list_reports(scan_id: str, db=Depends(get_db)) -> list[dict]:
    """List generated reports for a scan."""
    rows = await db.execute(Report.__table__.select().where(Report.scan_id == scan_id))
    return [dict(r) for r in rows.mappings().all()]


@router.post("/{scan_id}/generate")
async def generate(scan_id: str, db=Depends(get_db)) -> dict:
    """Regenerate the report for a scan (e.g. after triage completes)."""
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return await generate_report(scan_id)


@router.get("/{scan_id}/{kind}", response_model=None)
async def fetch(scan_id: str, kind: str, db=Depends(get_db)):
    """Fetch a generated report file by kind (json|html)."""
    kind = kind.lower()
    if kind not in ("json", "html"):
        raise HTTPException(status_code=400, detail="kind must be json or html")
    rows = await db.execute(
        Report.__table__.select().where(
            Report.scan_id == scan_id,
            Report.kind == kind,
        )
    )
    report = rows.first()
    if not report:
        raise HTTPException(status_code=404, detail=f"No {kind} report found")
    path = report["path"]
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Report file missing on disk")
    if kind == "json":
        with open(path) as fh:
            return JSONResponse(content=fh.read())
    return FileResponse(
        path, media_type="text/html", filename=os.path.basename(path)
    )
