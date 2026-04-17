from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import json
import socket
from typing import Optional
from urllib.parse import urlparse
from fastapi import APIRouter, HTTPException, Depends, Body
from pydantic import BaseModel
import requests

from sqlalchemy.orm import Session

from backend.services.nuclei_service import run_nuclei
from backend.services.nikto_service import run_nikto
from backend.services.ojs_auth_service import login_ojs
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
    use_authenticated_scan = bool(username and password)

    # VALIDASI URL
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")

    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Invalid URL")

    target_status = check_target_reachable(url)
    if not target_status["ok"]:
        return {
            "target": url,
            "target_valid": False,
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
                }
            },
            "history_id": None,
            "scanned_at": datetime.utcnow().isoformat()
        }

    auth_status = {
        "attempted": use_authenticated_scan,
        "ok": False,
        "error": "",
        "crawled_urls": []
    }
    nuclei_targets = [url]
    cookie_header = ""

    if use_authenticated_scan:
        auth_result = login_ojs(url, username, password)
        auth_status = {
            "attempted": True,
            "ok": auth_result.get("ok", False),
            "error": auth_result.get("error", ""),
            "crawled_urls": auth_result.get("authenticated_urls", [])
        }

        if not auth_status["ok"]:
            return {
                "target": url,
                "target_valid": True,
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
        nuclei_future = executor.submit(run_nuclei, nuclei_targets, cookie_header)
        nikto_future = executor.submit(run_nikto, url, cookie_header)
        nuclei_scan = nuclei_future.result()
        nikto_scan = nikto_future.result()

    nuclei_result = nuclei_scan.get("findings", [])
    nikto_output = nikto_scan.get("stdout", "")

    scanner_status = {
        "target": target_status,
        "auth": auth_status,
        "nuclei": {
            "ok": nuclei_scan.get("ok", False),
            "error": nuclei_scan.get("error", "")
        },
        "nikto": {
            "ok": nikto_scan.get("ok", False),
            "optional": nikto_scan.get("optional", True),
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
    vulnerabilities.extend(run_basic_web_checks(target_status))
    vulnerabilities.extend(parse_nikto_output(nikto_output))

    scan_record = Scan(
        target=url,
        vulnerabilities=json.dumps(vulnerabilities, ensure_ascii=False),
        source="Authenticated Nuclei+Nikto" if use_authenticated_scan else "Nuclei+Nikto",
        timestamp=datetime.utcnow().isoformat()
    )
    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "target": url,
        "target_valid": True,
        "message": "",
        "authenticated": auth_status["ok"],
        "authenticated_urls": auth_status["crawled_urls"],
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
