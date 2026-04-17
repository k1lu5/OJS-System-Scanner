import subprocess
import shutil
import os
from pathlib import Path

from backend.config import NIKTO_PATH, PERL_PATH


def _existing_file(path):
    return path and Path(path).expanduser().exists()


def _resolve_nikto_command(target):
    project_root = Path(__file__).resolve().parents[2]
    nikto_candidates = [
        os.environ.get("NIKTO_PATH"),
        NIKTO_PATH,
        project_root / "tools" / "nikto" / "program" / "nikto.pl",
        project_root / "tools" / "nikto" / "nikto.pl",
        project_root / "nikto" / "program" / "nikto.pl",
        project_root / "nikto" / "nikto.pl",
        Path("C:/Tools/nikto/program/nikto.pl"),
        Path("C:/Tools/nikto/nikto.pl"),
        Path("C:/nikto/program/nikto.pl"),
        Path("C:/nikto/nikto.pl"),
    ]

    for candidate in nikto_candidates:
        if not _existing_file(candidate):
            continue

        nikto_path = str(Path(candidate).expanduser())
        suffix = Path(nikto_path).suffix.lower()
        if suffix == ".pl":
            perl_path = os.environ.get("PERL_PATH") or PERL_PATH or shutil.which("perl")
            if not perl_path:
                return None, f"Nikto found at {nikto_path}, but Perl is not installed or not available in PATH"
            return [str(perl_path), nikto_path, "-h", target], ""

        return [nikto_path, "-h", target], ""

    nikto_from_path = shutil.which("nikto")
    if nikto_from_path:
        return [nikto_from_path, "-h", target], ""

    return None, (
        "Nikto is not installed or not configured. Set NIKTO_PATH in backend/config.py "
        'for example: NIKTO_PATH = r"C:\\Tools\\nikto\\program\\nikto.pl"'
    )

def run_nikto(target, cookie_header=None):
    command, resolve_error = _resolve_nikto_command(target)
    if not command:
        return {
            "ok": False,
            "optional": True,
            "stdout": "",
            "error": resolve_error,
            "stderr": ""
        }

    if cookie_header:
        command.extend(["-Option", f"STATIC-COOKIE={cookie_header}"])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45
        )
        return {
            "ok": result.returncode == 0,
            "optional": True,
            "stdout": result.stdout or "",
            "error": (result.stderr or "").strip() if result.returncode != 0 else "",
            "stderr": (result.stderr or "").strip()
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "optional": True,
            "stdout": "",
            "error": "Nikto scan timeout. Nuclei results are still returned when available.",
            "stderr": ""
        }
    except Exception as e:
        return {
            "ok": False,
            "optional": True,
            "stdout": "",
            "error": str(e),
            "stderr": ""
        }
