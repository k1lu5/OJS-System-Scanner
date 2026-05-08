import re
from urllib.parse import urljoin, urlparse

import requests


OJS_INDICATORS = [
    "Open Journal Systems",
    "Public Knowledge Project",
    "pkp",
    "pkp.sfu.ca/ojs",
    "pkp-lib",
    "pkp.min.js",
    "pkp_structure",
    "ojs:",
    "/index.php/",
    "page-login",
    "page-issue",
    "page-about",
]


def _extract_ojs_version(text):
    patterns = [
        r"Open Journal Systems(?:\s*</?[^>]+>|\s|&nbsp;|:|-)*v?([2-4](?:\.\d+){1,4})",
        r"\bOJS(?:\s*</?[^>]+>|\s|&nbsp;|:|-)*v?([2-4](?:\.\d+){1,4})",
        r"pkp-ojs[-_/]v?([2-4][\d._-]+)",
        r"ojs(?:Version|_version| version)(?:\s*</?[^>]+>|\s|=|:|\"|')+v?([2-4](?:\.\d+){1,4})",
        r"version(?:\s*</?[^>]+>|\s|=|:|\"|')+v?([2-4](?:\.\d+){1,4})(?=.*Open Journal Systems)",
    ]

    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).replace("_", ".").replace("-", ".").strip(".")

    return ""


def _extract_journal_paths(text):
    slugs = set(re.findall(r"/index\.php/([^/\"'#?<>\s]+)", text, re.IGNORECASE))
    blocked = {
        "index",
        "api",
        "user",
        "login",
        "search",
        "about",
        "issue",
        "catalog",
        "management",
        "submission",
    }
    return sorted(slug for slug in slugs if slug.lower() not in blocked)[:10]


def _build_version_probe_paths(body):
    probe_paths = [
        "/index.php/index/about/aboutThisPublishingSystem",
        "/index.php/index/about",
        "/index.php/index/login",
    ]

    for slug in _extract_journal_paths(body):
        probe_paths.extend([
            f"/index.php/{slug}/about/aboutThisPublishingSystem",
            f"/index.php/{slug}/about",
            f"/index.php/{slug}/issue/current",
        ])

    return list(dict.fromkeys(probe_paths))


def detect_ojs(url):
    try:
        session = requests.Session()
        response = session.get(
            url,
            timeout=8,
            verify=True,
            allow_redirects=True,
            headers={"User-Agent": "OJS-Repository-Scanner/1.0"},
        )

        body = response.text or ""
        headers = {
            key.lower(): value
            for key, value in response.headers.items()
        }
        combined = " ".join([
            body[:50000],
            headers.get("x-powered-by", ""),
            headers.get("server", ""),
        ])

        indicators = [
            indicator
            for indicator in OJS_INDICATORS
            if indicator.lower() in combined.lower()
        ]
        version = _extract_ojs_version(combined)
        version_source = response.url if version else ""

        probe_paths = _build_version_probe_paths(body)
        probed_urls = []

        for path in probe_paths:
            probe_url = urljoin(response.url, path)
            try:
                probe = session.get(
                    probe_url,
                    timeout=5,
                    verify=True,
                    allow_redirects=True,
                    headers={"User-Agent": "OJS-Repository-Scanner/1.0"},
                )
                probed_urls.append({
                    "url": probe.url,
                    "status_code": probe.status_code,
                })

                probe_text = probe.text or ""
                if not version:
                    version = _extract_ojs_version(probe_text)
                    version_source = probe.url if version else ""

                for indicator in OJS_INDICATORS:
                    if indicator.lower() in probe_text.lower() and indicator not in indicators:
                        indicators.append(indicator)
            except requests.RequestException:
                continue

        is_ojs = len(indicators) > 0
        version_message = (
            f"OJS version {version} ditemukan dari halaman publik."
            if version
            else "Versi OJS tidak terekspos publik pada halaman yang diperiksa."
        )
        return {
            "ok": True,
            "is_ojs": is_ojs,
            "status": "PKP OJS Repository Detected" if is_ojs else "PKP OJS indicators not found",
            "version": version,
            "version_source": version_source,
            "version_message": version_message,
            "indicators": indicators,
            "final_url": response.url,
            "status_code": response.status_code,
            "host": urlparse(response.url).netloc,
            "probed_urls": probed_urls,
            "message": (
                "Target terlihat seperti repository/jurnal berbasis PKP OJS."
                if is_ojs
                else "Target dapat diakses, tetapi indikator PKP OJS belum ditemukan. Scan external DAST khusus OJS tidak dijalankan untuk target ini."
            ),
        }
    except requests.RequestException as exc:
        return {
            "ok": False,
            "is_ojs": False,
            "status": "OJS detection failed",
            "version": "",
            "version_source": "",
            "version_message": "Versi OJS tidak dapat diperiksa karena deteksi gagal.",
            "indicators": [],
            "final_url": url,
            "status_code": None,
            "host": urlparse(url).netloc,
            "probed_urls": [],
            "message": "Deteksi OJS gagal karena target tidak dapat diperiksa.",
            "error": str(exc),
        }
