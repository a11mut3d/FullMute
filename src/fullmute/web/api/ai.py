"""Optional AI analysis endpoints.

The AI pipeline is advisory only: it never executes exploits and it only reads
stored scan results. Long-running analysis runs in a worker thread so the web
event loop stays responsive.
"""

import asyncio
import threading
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse

from fullmute.utils.logger import setup_logger
from fullmute.web.ai_service import (
    get_ai_settings_for_user,
    get_stored_artifacts,
    get_stored_report,
    list_stored_reports,
    report_markdown,
    run_scan_ai_analysis,
)
from fullmute.web.auth import get_current_user
from fullmute.web.database import get_scan

logger = setup_logger()

router = APIRouter()

_jobs: Dict[int, Dict[str, Any]] = {}
_jobs_lock = threading.Lock()


def _authorize_scan(scan_id: int, current_user: dict) -> Dict[str, Any]:
    scan = get_scan(
        scan_id=scan_id,
        user_id=current_user["id"],
        role=current_user["role"],
        organization_id=current_user.get("organization_id"),
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _job_snapshot(scan_id: int) -> Optional[Dict[str, Any]]:
    with _jobs_lock:
        job = _jobs.get(scan_id)
        return dict(job) if job else None


def _update_job(scan_id: int, **fields: Any) -> None:
    with _jobs_lock:
        job = _jobs.setdefault(scan_id, {})
        job.update(fields)


def _run_analysis_job(scan_id: int, user_id: int) -> None:
    """Worker entry point executed in a dedicated thread."""
    _update_job(scan_id, status="running", started_at=time.time(), error=None)
    try:
        report = asyncio.run(run_scan_ai_analysis(scan_id, user_id))
    except Exception as exc:
        logger.warning("AI analysis failed for scan %s: %s", scan_id, exc)
        _update_job(
            scan_id,
            status="failed",
            error=str(exc)[:500],
            finished_at=time.time(),
        )
        return
    _update_job(
        scan_id,
        status="completed",
        report_id=report.get("report_id"),
        risk_level=(report.get("summary") or {}).get("risk_level"),
        ai_used=bool(report.get("ai_used")),
        finished_at=time.time(),
    )


@router.get("/status")
async def get_ai_status(
    scan_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
):
    settings = get_ai_settings_for_user(current_user["id"])
    payload: Dict[str, Any] = {"settings": settings.public_dict()}
    if scan_id is not None:
        _authorize_scan(scan_id, current_user)
        payload["job"] = _job_snapshot(scan_id)
    return payload


@router.post("/scans/{scan_id}/analyze", status_code=status.HTTP_202_ACCEPTED)
async def analyze_scan_with_ai(
    scan_id: int,
    current_user: dict = Depends(get_current_user),
):
    scan = _authorize_scan(scan_id, current_user)
    if scan.get("status") in {"running", "pending", "queued"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Wait for the scan to finish before running AI analysis",
        )

    settings = get_ai_settings_for_user(current_user["id"])
    if not settings.enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="AI analysis is disabled in your settings",
        )
    if not settings.configured:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Configure the AI provider URL and model before running analysis",
        )

    job = _job_snapshot(scan_id)
    if job and job.get("status") in {"queued", "running"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="AI analysis is already running for this scan",
        )

    _update_job(
        scan_id,
        status="queued",
        started_at=None,
        finished_at=None,
        error=None,
        report_id=None,
        risk_level=None,
        ai_used=False,
        model=settings.model,
        requested_by=current_user["id"],
    )
    thread = threading.Thread(
        target=_run_analysis_job,
        args=(scan_id, current_user["id"]),
        name=f"fullmute-ai-{scan_id}",
        daemon=True,
    )
    thread.start()
    return {"status": "queued", "scan_id": scan_id}


@router.get("/scans/{scan_id}/job")
async def get_analysis_job(
    scan_id: int,
    current_user: dict = Depends(get_current_user),
):
    _authorize_scan(scan_id, current_user)
    return {"scan_id": scan_id, "job": _job_snapshot(scan_id)}


@router.get("/scans/{scan_id}/reports")
async def get_scan_ai_reports(
    scan_id: int,
    limit: int = Query(20, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    _authorize_scan(scan_id, current_user)
    return {
        "scan_id": scan_id,
        "reports": list_stored_reports(scan_id, limit=limit),
    }


@router.get("/scans/{scan_id}/report")
async def get_scan_ai_report(
    scan_id: int,
    report_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
):
    _authorize_scan(scan_id, current_user)
    report = get_stored_report(scan_id, report_id=report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No AI report found for this scan",
        )
    return report


@router.get("/scans/{scan_id}/report/markdown", response_class=PlainTextResponse)
async def download_scan_ai_report(
    scan_id: int,
    report_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
):
    _authorize_scan(scan_id, current_user)
    report = get_stored_report(scan_id, report_id=report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No AI report found for this scan",
        )
    return PlainTextResponse(
        report_markdown(report),
        headers={
            "Content-Disposition": (
                f'attachment; filename="fullmute-scan-{scan_id}-report.md"'
            )
        },
    )


@router.get("/scans/{scan_id}/artifacts")
async def get_scan_artifact_analyses(
    scan_id: int,
    current_user: dict = Depends(get_current_user),
):
    _authorize_scan(scan_id, current_user)
    return get_stored_artifacts(scan_id)
