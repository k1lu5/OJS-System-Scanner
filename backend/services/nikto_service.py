import subprocess
import shutil

def run_nikto(target):
    if not shutil.which("nikto"):
        return {
            "ok": False,
            "stdout": "",
            "error": "Nikto is not installed or not available in PATH",
            "stderr": ""
        }

    try:
        result = subprocess.run(
            ["nikto", "-h", target],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180
        )
        return {
            "ok": result.returncode == 0,
            "stdout": result.stdout or "",
            "error": (result.stderr or "").strip() if result.returncode != 0 else "",
            "stderr": (result.stderr or "").strip()
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "stdout": "",
            "error": "Nikto scan timeout",
            "stderr": ""
        }
    except Exception as e:
        return {
            "ok": False,
            "stdout": "",
            "error": str(e),
            "stderr": ""
        }
