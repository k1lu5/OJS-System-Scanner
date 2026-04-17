from datetime import datetime
import json
from urllib.parse import urlparse
from fastapi import APIRouter, HTTPException, Depends

from sqlalchemy.orm import Session

from backend.services.nuclei_service import run_nuclei
from backend.services.nikto_service import run_nikto
from backend.services.owasp_mapper import map_to_owasp
from backend.services.risk_engine import calculate_risk
from backend.services.recommendation_engine import get_recommendation
from backend.database import get_db
from backend.models.scan import Scan

router = APIRouter()


def parse_nikto_output(output):
    vulnerabilities = []
    for line in output.splitlines():
        text = line.strip()
        if not text or not text.startswith("+"):
            continue

        detail = text.lstrip("+ ").strip()
        if not detail:
            continue

        lower = detail.lower()
        severity = "low"
        if any(term in lower for term in ["ssl", "https", "xss", "cross-site", "command execution", "remote", "traversal", "sensitive"]):
            severity = "high"
        elif any(term in lower for term in ["warning", "deprecated", "cgi", "apache", "server", "information"]):
            severity = "medium"

        score = calculate_risk(
            3 if severity == "high" else 2 if severity == "medium" else 1,
            3 if severity == "high" else 2 if severity == "medium" else 1,
            3 if severity == "high" else 2 if severity == "medium" else 1,
        )

        vulnerabilities.append({
            "type": detail.split(":")[0],
            "level": severity.capitalize(),
            "score": score,
            "owasp": map_to_owasp(detail),
            "recommendation": get_recommendation(detail),
            "source": "Nikto",
            "description": detail
        })

    return vulnerabilities


@router.post("/")
def scan_target(url: str, db: Session = Depends(get_db)):

    # VALIDASI URL
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Invalid URL")

    nuclei_scan = run_nuclei(url)
    nikto_scan = run_nikto(url)

    nuclei_result = nuclei_scan.get("findings", [])
    nikto_output = nikto_scan.get("stdout", "")

    scanner_status = {
        "nuclei": {
            "ok": nuclei_scan.get("ok", False),
            "error": nuclei_scan.get("error", "")
        },
        "nikto": {
            "ok": nikto_scan.get("ok", False),
            "error": nikto_scan.get("error", "")
        }
    }

    vulnerabilities = []

    # =========================
    # PARSE NUCLEI RESULT
    # =========================
    for item in nuclei_result:
        name = item.get("info", {}).get("name", "Unknown")
        severity = item.get("info", {}).get("severity", "low").lower()

        # mapping severity → risk score
        if severity == "critical":
            impact, likelihood, exploit = 3,3,3
        elif severity == "high":
            impact, likelihood, exploit = 3,3,2
        elif severity == "medium":
            impact, likelihood, exploit = 2,2,2
        else:
            impact, likelihood, exploit = 1,1,1

        score = calculate_risk(impact, likelihood, exploit)

        vulnerabilities.append({
            "type": name,
            "level": severity.capitalize(),
            "score": score,
            "owasp": map_to_owasp(name),
            "recommendation": get_recommendation(name),
            "source": "Nuclei"
        })

    # =========================
    # REAL RESULT (NO DUMMY)
    # =========================
    vulnerabilities.extend(parse_nikto_output(nikto_output))

    scan_record = Scan(
        target=url,
        vulnerabilities=json.dumps(vulnerabilities, ensure_ascii=False),
        source="Nuclei+Nikto",
        timestamp=datetime.utcnow().isoformat()
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "target": url,
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "scanner_status": scanner_status,
        "history_id": scan_record.id,
        "scanned_at": scan_record.timestamp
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
            "vulnerabilities": json.loads(item.vulnerabilities or "[]")
        }
        for item in scans
    ]
