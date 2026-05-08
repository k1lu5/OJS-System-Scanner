from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import json
import socket
from typing import Optional
from urllib.parse import urlparse
from fastapi import APIRouter, HTTPException, Depends, Body
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
import requests

from sqlalchemy.orm import Session

from backend.services.nuclei_service import run_nuclei
from backend.services.nikto_service import run_nikto
from backend.services.ojs_auth_service import login_ojs
from backend.services.ojs_scanner import detect_ojs
from backend.services.llm_reasoning_service import enrich_vulnerabilities_with_reasoning
from backend.services.pdf_report_service import generate_scan_pdf
from backend.services.internal_ojs_scan_service import run_internal_ojs_scan
from backend.services.owasp_mapper import map_to_owasp
from backend.services.risk_engine import calculate_risk
from backend.services.recommendation_engine import get_recommendation
from backend.database import get_db
from backend.models.scan import Scan

router = APIRouter()


class ScanRequest(BaseModel):
    url: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    internal_path: Optional[str] = None


def domain_resolves(hostname):
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except socket.gaierror:
        return False


def check_target_reachable(url):
    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname or not domain_resolves(hostname):
        return {
            "ok": False,
            "target_valid": False,
            "status_code": None,
            "headers": {},
            "message": "Situs ini tidak ditemukan atau domainnya tidak terdaftar.",
            "error": f"Domain cannot be resolved: {hostname or url}"
        }

    try:
        response = requests.get(
            url,
            timeout=6,
            verify=True,
            allow_redirects=True,
            headers={"User-Agent": "OJS-Security-Scanner/1.0"}
        )
        return {
            "ok": response.status_code < 500,
            "target_valid": response.status_code < 500,
            "status_code": response.status_code,
            "headers": dict(response.headers),
            "message": "",
            "error": "" if response.status_code < 500 else f"Target returned HTTP {response.status_code}"
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "target_valid": False,
            "status_code": None,
            "headers": {},
            "message": "Situs ini tidak dapat diakses. Pastikan URL benar dan situsnya sedang online.",
            "error": f"Target is not reachable: {exc}"
        }


def run_basic_web_checks(target_status):
    headers = {
        key.lower(): value
        for key, value in target_status.get("headers", {}).items()
    }
    checks = [
        {
            "header": "content-security-policy",
            "type": "Missing Content-Security-Policy Header",
            "level": "Medium",
            "owasp": "A05:2021 - Security Misconfiguration",
            "recommendation": "Add a Content-Security-Policy header to reduce XSS and content injection risk."
        },
        {
            "header": "x-frame-options",
            "type": "Missing X-Frame-Options Header",
            "level": "Medium",
            "owasp": "A05:2021 - Security Misconfiguration",
            "recommendation": "Add X-Frame-Options or frame-ancestors in CSP to reduce clickjacking risk."
        },
        {
            "header": "x-content-type-options",
            "type": "Missing X-Content-Type-Options Header",
            "level": "Low",
            "owasp": "A05:2021 - Security Misconfiguration",
            "recommendation": "Add X-Content-Type-Options: nosniff to prevent MIME type sniffing."
        },
        {
            "header": "referrer-policy",
            "type": "Missing Referrer-Policy Header",
            "level": "Low",
            "owasp": "A01:2021 - Broken Access Control",
            "recommendation": "Add a Referrer-Policy header such as strict-origin-when-cross-origin."
        },
        {
            "header": "permissions-policy",
            "type": "Missing Permissions-Policy Header",
            "level": "Low",
            "owasp": "A05:2021 - Security Misconfiguration",
            "recommendation": "Add a Permissions-Policy header to restrict browser features not used by the app."
        },
    ]

    vulnerabilities = []
    for check in checks:
        if check["header"] in headers:
            continue

        impact = 2 if check["level"] == "Medium" else 1
        score = calculate_risk(impact, 2, 1)
        vulnerabilities.append({
            "type": check["type"],
            "level": check["level"],
            "score": score,
            "owasp": check["owasp"],
            "recommendation": check["recommendation"],
            "source": "Basic Web Check",
            "description": f"HTTP response is missing the {check['header']} security header."
        })

    return vulnerabilities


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
def scan_target(
    url: Optional[str] = None,
    payload: Optional[ScanRequest] = Body(None),
    db: Session = Depends(get_db)
):
    if payload and payload.url:
        url = payload.url

    username = payload.username.strip() if payload and payload.username else ""
    password = payload.password if payload and payload.password else ""
    internal_path = payload.internal_path.strip() if payload and payload.internal_path else ""
    use_authenticated_scan = bool(url and username and password)

    # VALIDASI URL
    if not url and not internal_path:
        raise HTTPException(status_code=400, detail="URL or internal OJS path is required")

    parsed = urlparse(url) if url else None
    if url and (not parsed.scheme or not parsed.netloc):
        raise HTTPException(status_code=400, detail="Invalid URL")

    target_status = check_target_reachable(url) if url else {
        "ok": False,
        "target_valid": False,
        "status_code": None,
        "headers": {},
        "message": "External DAST scan skipped because URL was not provided.",
        "error": ""
    }
    internal_scan = run_internal_ojs_scan(internal_path) if internal_path else {
        "ok": False,
        "enabled": False,
        "error": "Internal SAST scan skipped because no OJS source path was provided.",
        "findings": [],
        "metadata": {},
    }

    if url and not target_status["ok"] and not internal_path:
        return {
            "target": url,
            "target_valid": False,
            "repository_status": {
                "ok": False,
                "is_ojs": False,
                "status": "Target unreachable",
                "message": "Repository kampus tidak dapat diperiksa karena URL tidak dapat diakses."
            },
            "message": target_status.get("message", "Situs ini tidak dapat diakses."),
            "total_vulnerabilities": 0,
            "vulnerabilities": [],
            "scanner_status": {
                "target": target_status,
                "nuclei": {
                    "ok": False,
                    "error": "Nuclei scan skipped because target is not reachable"
                },
                "nikto": {
                    "ok": False,
                    "error": "Nikto scan skipped because target is not reachable"
                },
                "internal_sast": {
                    "ok": internal_scan.get("ok", False),
                    "enabled": internal_scan.get("enabled", False),
                    "error": internal_scan.get("error", ""),
                    "metadata": internal_scan.get("metadata", {})
                }
            },
            "history_id": None,
            "scanned_at": datetime.utcnow().isoformat()
        }

    repository_status = detect_ojs(url) if url and target_status["ok"] else {
        "ok": False,
        "is_ojs": bool(internal_scan.get("metadata", {}).get("is_ojs_source")),
        "status": "Internal PKP OJS Source Detected" if internal_scan.get("metadata", {}).get("is_ojs_source") else "External PKP OJS detection skipped",
        "version": internal_scan.get("metadata", {}).get("ojs_version", ""),
        "version_source": internal_scan.get("metadata", {}).get("version_source", ""),
        "version_message": "Versi OJS dibaca dari source internal." if internal_scan.get("metadata", {}).get("ojs_version") else "",
        "indicators": ["internal_source"] if internal_scan.get("metadata", {}).get("is_ojs_source") else [],
        "final_url": url or "",
        "status_code": None,
        "probed_urls": [],
        "message": "External DAST dilewati; hasil berasal dari internal PKP OJS SAST." if not url else "External DAST dilewati karena target tidak dapat diakses.",
    }
    external_ojs_confirmed = bool(repository_status.get("is_ojs")) if url and target_status["ok"] else False
    internal_ojs_confirmed = bool(internal_scan.get("metadata", {}).get("is_ojs_source"))

    if not external_ojs_confirmed and not internal_ojs_confirmed:
        reason = (
            "Target/path yang diberikan tidak terdeteksi sebagai PKP OJS. "
            "Scanner ini difokuskan hanya untuk repository PKP OJS, sehingga scan generic tidak dijalankan."
        )
        return {
            "target": url or internal_path,
            "target_valid": False,
            "repository_status": repository_status,
            "message": reason,
            "authenticated": False,
            "authenticated_urls": [],
            "internal_scan": {
                "ok": internal_scan.get("ok", False),
                "enabled": internal_scan.get("enabled", False),
                "error": internal_scan.get("error", ""),
                "metadata": internal_scan.get("metadata", {})
            },
            "total_vulnerabilities": 0,
            "vulnerabilities": [],
            "scanner_status": {
                "target": target_status,
                "repository": repository_status,
                "internal_sast": {
                    "ok": internal_scan.get("ok", False),
                    "enabled": internal_scan.get("enabled", False),
                    "error": internal_scan.get("error", ""),
                    "metadata": internal_scan.get("metadata", {})
                },
                "nuclei": {
                    "ok": False,
                    "error": "Nuclei external DAST skipped because target is not detected as PKP OJS."
                },
                "nikto": {
                    "ok": False,
                    "optional": True,
                    "error": "Nikto external DAST skipped because target is not detected as PKP OJS."
                }
            },
            "history_id": None,
            "scanned_at": datetime.utcnow().isoformat()
        }

    use_authenticated_scan = bool(external_ojs_confirmed and username and password)

    auth_status = {
        "attempted": use_authenticated_scan,
        "ok": False,
        "error": "",
        "crawled_urls": []
    }
    nuclei_targets = [url] if url else []
    cookie_header = ""

    if use_authenticated_scan:
        auth_result = login_ojs(url, username, password)
        auth_status = {
            "attempted": True,
            "ok": auth_result.get("ok", False),
            "error": auth_result.get("error", ""),
            "crawled_urls": auth_result.get("authenticated_urls", [])
        }

        if not auth_status["ok"] and not internal_path:
            return {
                "target": url,
                "target_valid": True,
                "repository_status": repository_status,
                "message": "Login OJS gagal. Periksa URL, username, dan password.",
                "total_vulnerabilities": 0,
                "vulnerabilities": [],
                "scanner_status": {
                    "target": target_status,
                    "auth": auth_status,
                    "nuclei": {
                        "ok": False,
                        "error": "Nuclei scan skipped because OJS authentication failed"
                    },
                    "nikto": {
                        "ok": False,
                        "optional": True,
                        "error": "Nikto scan skipped because OJS authentication failed"
                    }
                },
                "history_id": None,
                "scanned_at": datetime.utcnow().isoformat()
            }

        cookie_header = auth_result.get("cookie_header", "")
        nuclei_targets.extend(auth_status["crawled_urls"])
        nuclei_targets = list(dict.fromkeys(nuclei_targets))

    with ThreadPoolExecutor(max_workers=2) as executor:
        nuclei_future = executor.submit(run_nuclei, nuclei_targets, cookie_header) if external_ojs_confirmed and (not use_authenticated_scan or auth_status["ok"]) else None
        nikto_future = executor.submit(run_nikto, url, cookie_header) if external_ojs_confirmed and (not use_authenticated_scan or auth_status["ok"]) else None
        nuclei_scan = nuclei_future.result() if nuclei_future else {
            "ok": False,
            "findings": [],
            "error": "Nuclei external DAST skipped.",
            "stderr": ""
        }
        nikto_scan = nikto_future.result() if nikto_future else {
            "ok": False,
            "optional": True,
            "stdout": "",
            "error": "Nikto external DAST skipped.",
            "stderr": ""
        }

    nuclei_result = nuclei_scan.get("findings", [])
    nikto_output = nikto_scan.get("stdout", "")

    scanner_status = {
        "target": target_status,
        "repository": repository_status,
        "auth": auth_status,
        "nuclei": {
            "ok": nuclei_scan.get("ok", False),
            "error": nuclei_scan.get("error", "")
        },
        "nikto": {
            "ok": nikto_scan.get("ok", False),
            "optional": nikto_scan.get("optional", True),
            "error": nikto_scan.get("error", "")
        },
        "internal_sast": {
            "ok": internal_scan.get("ok", False),
            "enabled": internal_scan.get("enabled", False),
            "error": internal_scan.get("error", ""),
            "metadata": internal_scan.get("metadata", {})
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
    if external_ojs_confirmed:
        vulnerabilities.extend(run_basic_web_checks(target_status))
        vulnerabilities.extend(parse_nikto_output(nikto_output))
    if internal_ojs_confirmed:
        vulnerabilities.extend(internal_scan.get("findings", []))
    vulnerabilities, llm_status = enrich_vulnerabilities_with_reasoning(
        url or internal_path,
        repository_status,
        vulnerabilities
    )
    scanner_status["llm_reasoning"] = llm_status

    scan_record = Scan(
        target=url or internal_path,
        vulnerabilities=json.dumps(vulnerabilities, ensure_ascii=False),
        source="PKP OJS External DAST + Internal SAST" if internal_ojs_confirmed and external_ojs_confirmed else "PKP OJS Internal SAST" if internal_ojs_confirmed else "Authenticated PKP OJS DAST" if use_authenticated_scan else "PKP OJS DAST",
        timestamp=datetime.utcnow().isoformat()
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "target": url or internal_path,
        "target_valid": bool(target_status.get("ok") or internal_scan.get("ok")),
        "repository_status": repository_status,
        "message": "",
        "authenticated": auth_status["ok"],
        "authenticated_urls": auth_status["crawled_urls"],
        "internal_scan": {
            "ok": internal_scan.get("ok", False),
            "enabled": internal_scan.get("enabled", False),
            "error": internal_scan.get("error", ""),
            "metadata": internal_scan.get("metadata", {})
        },
        "total_vulnerabilities": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
        "scanner_status": scanner_status,
        "llm_reasoning": llm_status,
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
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"'
        },
    )
