"""Results endpoints: findings, targets, reports."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ..database import Finding, Report, Target, get_db

router = APIRouter(prefix="/api/results", tags=["results"])


@router.get("/{scan_id}")
async def get_results(scan_id: str, db=Depends(get_db)) -> dict:
    """Return full results for a scan: findings, targets, reports."""
    findings = list(
        (await db.execute(Finding.__table__.select().where(Finding.scan_id == scan_id)))
        .mappings()
        .all()
    )
    targets = list(
        (await db.execute(Target.__table__.select().where(Target.scan_id == scan_id)))
        .mappings()
        .all()
    )
    reports = list(
        (await db.execute(Report.__table__.select().where(Report.scan_id == scan_id)))
        .mappings()
        .all()
    )
    return {
        "scan_id": scan_id,
        "findings": [dict(f) for f in findings],
        "targets": [dict(t) for t in targets],
        "reports": [dict(r) for r in reports],
    }


@router.get("/{scan_id}/findings")
async def get_findings(scan_id: str, db=Depends(get_db)) -> list[dict]:
    """Return findings for a scan."""
    rows = await db.execute(
        Finding.__table__.select().where(Finding.scan_id == scan_id)
    )
    return [dict(r) for r in rows.mappings().all()]
