from datetime import datetime
import json
import os
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models.scan import Scan
from backend.services.llm_reasoning_service import enrich_vulnerabilities_with_reasoning
from backend.services.ojs_scanner import run_ojs_sast_scan
from backend.services.pdf_report_service import generate_scan_pdf

router = APIRouter()


class ScanRequest(BaseModel):
    internal_path: Optional[str] = None


def _default_source_path():
    return os.environ.get("OJS_SOURCE_PATH", "ojs/ojs-main")


@router.post("/")
def scan_target(
    payload: Optional[ScanRequest] = Body(None),
    db: Session = Depends(get_db),
):
    source_path = ""
    target_label = ""
    if payload:
        source_path = (payload.internal_path or "").strip()

    source_path = source_path or _default_source_path()
    target_label = source_path

    sast_scan = run_ojs_sast_scan(source_path)
    repository_status = sast_scan.get("repository_status", {
        "ok": False,
        "is_ojs": False,
        "status": "PKP OJS source detection failed",
        "message": sast_scan.get("error", ""),
    })

    if not sast_scan.get("ok"):
        return {
            "target": target_label,
            "target_valid": False,
            "repository_status": repository_status,
            "message": sast_scan.get("error", "SAST agent gagal menjalankan scan."),
            "agent_mode": "sast_only",
            "total_vulnerabilities": 0,
            "vulnerabilities": [],
            "scanner_status": {
                "agent": {
                    "ok": False,
                    "mode": "sast_only",
                    "source_path": source_path,
                    "error": sast_scan.get("error", ""),
                }
            },
            "history_id": None,
            "scanned_at": datetime.utcnow().isoformat(),
        }

    vulnerabilities = sast_scan.get("findings", [])
    vulnerabilities, llm_status = enrich_vulnerabilities_with_reasoning(
        target_label,
        repository_status,
        vulnerabilities,
    )

    scan_record = Scan(
        target=target_label,
        vulnerabilities=json.dumps(vulnerabilities, ensure_ascii=False),
        source="PKP OJS SAST Agent",
        timestamp=sast_scan.get("scanned_at") or datetime.utcnow().isoformat(),
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "target": target_label,
        "target_valid": bool(repository_status.get("is_ojs")),
        "repository_status": repository_status,
        "message": "Scan SAST agent selesai.",
        "agent_mode": "sast_only",
        "internal_scan": {
            "ok": sast_scan.get("ok", False),
            "enabled": sast_scan.get("enabled", False),
            "error": sast_scan.get("error", ""),
            "metadata": sast_scan.get("metadata", {}),
        },
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "scanner_status": {
            "agent": {
                "ok": sast_scan.get("ok", False),
                "mode": "sast_only",
                "source_path": source_path,
                "error": sast_scan.get("error", ""),
                "metadata": sast_scan.get("metadata", {}),
            },
            "llm_reasoning": llm_status,
        },
        "llm_reasoning": llm_status,
        "history_id": scan_record.id,
        "scanned_at": scan_record.timestamp,
    }


@router.get("/history")
def scan_history(db: Session = Depends(get_db)):
    scans = db.query(Scan).order_by(Scan.id.desc()).limit(50).all()
    return [
        {
            "id": item.id,
            "target": item.target,
            "timestamp": item.timestamp,
            "source": item.source,
            "vulnerabilities": json.loads(item.vulnerabilities or "[]"),
        }
        for item in scans
    ]


@router.get("/report/{scan_id}")
def download_scan_report(scan_id: int, db: Session = Depends(get_db)):
    scan_record = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan_record:
        raise HTTPException(status_code=404, detail="Scan history not found")

    try:
        vulnerabilities = json.loads(scan_record.vulnerabilities or "[]")
    except json.JSONDecodeError:
        vulnerabilities = []

    try:
        pdf_buffer = generate_scan_pdf(scan_record, vulnerabilities)
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    filename = f"ojs-security-report-{scan_record.id}.pdf"
    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
