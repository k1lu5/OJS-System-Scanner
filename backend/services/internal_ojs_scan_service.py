import os
import re
from pathlib import Path

from backend.services.risk_engine import calculate_risk


TEXT_EXTENSIONS = {
    ".php",
    ".inc",
    ".ini",
    ".conf",
    ".env",
    ".json",
    ".xml",
    ".yml",
    ".yaml",
    ".tpl",
    ".js",
    ".htaccess",
}

SKIP_DIRS = {
    ".git",
    "cache",
    "node_modules",
    "vendor",
    "public",
    "tmp",
    "logs",
}

RISKY_PHP_FUNCTIONS = [
    "eval",
    "exec",
    "shell_exec",
    "system",
    "passthru",
    "proc_open",
    "popen",
    "assert",
    "unserialize",
]


def _risk(level):
    level = level.lower()
    if level == "critical":
        return calculate_risk(3, 3, 3)
    if level == "high":
        return calculate_risk(3, 3, 2)
    if level == "medium":
        return calculate_risk(2, 2, 2)
    return calculate_risk(1, 1, 1)


def _finding(vuln_type, level, description, recommendation, path="", line=None):
    location = path
    if line:
        location = f"{path}:{line}"

    return {
        "type": vuln_type,
        "level": level,
        "score": _risk(level),
        "owasp": "A05:2021 - Security Misconfiguration",
        "recommendation": recommendation,
        "source": "Internal SAST",
        "description": description,
        "location": location,
    }


def _read_text(path):
    try:
        if path.stat().st_size > 2_000_000:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _relative(root, path):
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _extract_ojs_version(root):
    candidates = [
        root / "dbscripts" / "xml" / "version.xml",
        root / "lib" / "pkp" / "dbscripts" / "xml" / "version.xml",
    ]

    for candidate in candidates:
        if not candidate.exists():
            continue

        text = _read_text(candidate)
        release = re.search(r"<release>([^<]+)</release>", text, re.IGNORECASE)
        version = re.search(r"<version>([^<]+)</version>", text, re.IGNORECASE)
        if release:
            return release.group(1).strip(), _relative(root, candidate)
        if version:
            return version.group(1).strip(), _relative(root, candidate)

    return "", ""


def _parse_ini_value(text, key):
    pattern = rf"^\s*{re.escape(key)}\s*=\s*(.+?)\s*$"
    match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    if not match:
        return ""
    return match.group(1).strip().strip('"').strip("'")


def _audit_config(root, findings):
    config_path = root / "config.inc.php"
    template_path = root / "config.TEMPLATE.inc.php"
    if not config_path.exists():
        if template_path.exists():
            return

        findings.append(_finding(
            "Missing OJS config.inc.php",
            "Low",
            "File config.inc.php tidak ditemukan. Ini normal untuk source repository OJS yang belum diinstall, tetapi perlu dicek untuk production.",
            "Jika path ini adalah production OJS, pastikan config.inc.php tersedia dan permission-nya aman. Jika hanya source repository, gunakan config.TEMPLATE.inc.php sebagai template instalasi.",
            "config.inc.php",
        ))
        return

    rel = _relative(root, config_path)
    text = _read_text(config_path)

    installed = _parse_ini_value(text, "installed").lower()
    if installed in {"off", "false", "0", "no"}:
        findings.append(_finding(
            "OJS Installer Still Enabled",
            "Critical",
            "Nilai installed pada config.inc.php menunjukkan installer OJS belum dinonaktifkan.",
            "Set installed = On setelah instalasi selesai agar halaman installer tidak dapat digunakan ulang.",
            rel,
        ))

    display_errors = _parse_ini_value(text, "display_errors").lower()
    if display_errors in {"on", "true", "1", "yes"}:
        findings.append(_finding(
            "PHP Error Display Enabled",
            "Medium",
            "display_errors aktif sehingga detail error internal dapat terekspos ke pengguna.",
            "Set display_errors = Off pada environment produksi dan kirim error ke file log internal.",
            rel,
        ))

    debug = _parse_ini_value(text, "debug").lower()
    if debug in {"on", "true", "1", "yes"}:
        findings.append(_finding(
            "OJS Debug Mode Enabled",
            "High",
            "Mode debug aktif pada konfigurasi OJS produksi.",
            "Nonaktifkan debug mode pada production karena dapat membocorkan path, query, dan detail internal aplikasi.",
            rel,
        ))

    session_check_ip = _parse_ini_value(text, "session_check_ip").lower()
    if session_check_ip in {"off", "false", "0", "no"}:
        findings.append(_finding(
            "Session IP Check Disabled",
            "Low",
            "session_check_ip nonaktif. Ini dapat mengurangi kontrol tambahan terhadap penyalahgunaan session.",
            "Evaluasi kembali kebutuhan session_check_ip sesuai arsitektur jaringan kampus dan reverse proxy yang digunakan.",
            rel,
        ))

    encryption = _parse_ini_value(text, "encryption").lower()
    if encryption in {"", "none", "off", "false", "0"}:
        findings.append(_finding(
            "Weak or Missing OJS Encryption Setting",
            "Medium",
            "Konfigurasi encryption tidak ditemukan atau tidak aktif.",
            "Gunakan konfigurasi enkripsi yang direkomendasikan OJS/PKP dan pastikan secret/salt tersimpan aman.",
            rel,
        ))

    password = _parse_ini_value(text, "password")
    if password == "":
        findings.append(_finding(
            "Empty Database Password in OJS Config",
            "High",
            "Password database pada config.inc.php kosong.",
            "Gunakan password database yang kuat dan batasi privilege akun database hanya untuk kebutuhan OJS.",
            rel,
        ))


def _iter_scannable_files(root):
    count = 0
    for current_root, dirs, files in os.walk(root):
        dirs[:] = [
            item
            for item in dirs
            if item not in SKIP_DIRS
        ]

        for file_name in files:
            path = Path(current_root) / file_name
            suffix = path.suffix.lower()
            if suffix not in TEXT_EXTENSIONS and file_name not in {".env", ".htaccess"}:
                continue
            count += 1
            if count > 5000:
                return
            yield path


def _audit_sensitive_files(root, findings):
    sensitive_names = {
        ".env",
        ".env.local",
        ".env.production",
        "backup.sql",
        "database.sql",
        "dump.sql",
    }
    backup_patterns = (".bak", ".backup", ".old", ".orig", ".save", ".sql", ".zip")

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name in sensitive_names or name.endswith(backup_patterns):
            rel = _relative(root, path)
            findings.append(_finding(
                "Sensitive or Backup File Present in OJS Directory",
                "Medium",
                f"File sensitif/backup ditemukan pada folder OJS: {rel}.",
                "Pindahkan backup, dump database, dan file env keluar dari web root serta lindungi dengan access control.",
                rel,
            ))


def _audit_risky_code(root, findings):
    function_pattern = re.compile(
        r"\b(" + "|".join(re.escape(name) for name in RISKY_PHP_FUNCTIONS) + r")\s*\(",
        re.IGNORECASE,
    )
    sql_concat_pattern = re.compile(
        r"(SELECT|INSERT|UPDATE|DELETE).*(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)",
        re.IGNORECASE,
    )

    for path in _iter_scannable_files(root):
        rel = _relative(root, path)
        text = _read_text(path)
        if not text:
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            function_match = function_pattern.search(line)
            if function_match:
                findings.append(_finding(
                    "Risky PHP Function Usage",
                    "High",
                    f"Fungsi PHP berisiko '{function_match.group(1)}' ditemukan pada kode OJS/plugin.",
                    "Review penggunaan fungsi ini. Hindari eksekusi command/code dinamis, validasi input, dan gunakan API aman.",
                    rel,
                    line_no,
                ))
                break

        for line_no, line in enumerate(text.splitlines(), start=1):
            if sql_concat_pattern.search(line):
                findings.append(_finding(
                    "Potential SQL Injection Pattern",
                    "High",
                    "Query SQL terlihat menggunakan input request secara langsung.",
                    "Gunakan prepared statement/DAO OJS dan validasi input sebelum dipakai dalam query.",
                    rel,
                    line_no,
                ))
                break


def _audit_git_directory(root, findings):
    git_path = root / ".git"
    if git_path.exists():
        findings.append(_finding(
            "Git Directory Present in OJS Root",
            "High",
            "Folder .git ditemukan pada root OJS. Jika web server salah konfigurasi, riwayat source code dapat terekspos.",
            "Hapus folder .git dari production atau pastikan web server memblokir akses ke dotfiles.",
            ".git",
        ))


def run_internal_ojs_scan(internal_path):
    if not internal_path:
        return {
            "ok": False,
            "enabled": False,
            "error": "Internal scan skipped because no OJS source path was provided.",
            "findings": [],
            "metadata": {},
        }

    root = Path(internal_path).expanduser()
    if not root.exists() or not root.is_dir():
        return {
            "ok": False,
            "enabled": True,
            "error": f"Internal OJS path not found or not a directory: {internal_path}",
            "findings": [],
            "metadata": {},
        }

    root = root.resolve()
    findings = []
    version, version_source = _extract_ojs_version(root)
    config_exists = (root / "config.inc.php").exists()
    config_template_exists = (root / "config.TEMPLATE.inc.php").exists()
    pkp_lib_exists = (root / "lib" / "pkp").exists()
    ojs_index_exists = (root / "index.php").exists()
    ojs_structure_exists = (root / "classes").exists() and (root / "plugins").exists()
    plugin_dir = root / "plugins"
    plugins = []
    if plugin_dir.exists():
        plugins = [
            item.name
            for item in plugin_dir.iterdir()
            if item.is_dir()
        ][:50]

    _audit_config(root, findings)
    _audit_git_directory(root, findings)
    _audit_sensitive_files(root, findings)
    _audit_risky_code(root, findings)

    is_ojs_source = (
        (config_exists or config_template_exists)
        and (pkp_lib_exists or ojs_structure_exists)
        and ojs_index_exists
    )
    if not is_ojs_source:
        findings.append(_finding(
            "Path Does Not Look Like PKP OJS Source Root",
            "Low",
            "Path internal tidak memiliki kombinasi indikator root PKP OJS seperti config.inc.php/config.TEMPLATE.inc.php, index.php, serta lib/pkp atau struktur classes/plugins.",
            "Pastikan path diarahkan ke root instalasi/source code PKP OJS, bukan folder aplikasi lain.",
            str(root),
        ))

    return {
        "ok": True,
        "enabled": True,
        "error": "",
        "findings": findings,
        "metadata": {
            "path": str(root),
            "is_ojs_source": is_ojs_source,
            "config_exists": config_exists,
            "config_template_exists": config_template_exists,
            "pkp_lib_exists": pkp_lib_exists,
            "ojs_structure_exists": ojs_structure_exists,
            "ojs_version": version,
            "version_source": version_source,
            "plugin_count": len(plugins),
            "plugins": plugins,
        },
    }
