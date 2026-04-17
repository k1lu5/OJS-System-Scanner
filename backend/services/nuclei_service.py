import subprocess
import json
import os
from pathlib import Path

def run_nuclei(target):
    findings = []

    try:
        project_root = Path(__file__).resolve().parents[2]
        nuclei_path = project_root / "nuclei.exe"

        if not nuclei_path.exists():
            return {
                "ok": False,
                "findings": findings,
                "error": f"Nuclei executable not found: {nuclei_path}",
                "stderr": ""
            }

        command = [
            str(nuclei_path),
            "-u", target,
            "-tags", "xss,sqli,misconfig",
            "-jsonl"
        ]

        templates_path = Path.home() / "nuclei-templates"
        if templates_path.exists():
            command.extend(["-templates", str(templates_path)])

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120
        )

        stdout = result.stdout or ""
        stderr = result.stderr or ""

        for line in stdout.splitlines():
            try:
                data = json.loads(line)
                findings.append(data)
            except Exception:
                continue

        return {
            "ok": result.returncode == 0,
            "findings": findings,
            "error": stderr.strip() if result.returncode != 0 else "",
            "stderr": stderr.strip()
        }

    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "findings": findings,
            "error": "Nuclei scan timeout",
            "stderr": ""
        }

    except Exception as e:
        return {
            "ok": False,
            "findings": findings,
            "error": str(e),
            "stderr": ""
        }
