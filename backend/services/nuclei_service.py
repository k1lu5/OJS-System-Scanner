import subprocess
import json
import os
import tempfile
from pathlib import Path

FAST_TEMPLATE_PATHS = [
    "http/misconfiguration/installer/ojs-installer.yaml",
    "http/vulnerabilities/pkp-lib-open-redirect.yaml",
    "http/cves/2022/CVE-2022-24181.yaml",
    "http/miscellaneous/directory-listing.yaml",
    "http/misconfiguration/weak-csp-detect.yaml",
    "http/misconfiguration/weak-hsts-detect.yaml",
    "http/misconfiguration/webdav-enabled.yaml",
    "http/exposures/configs/git-config.yaml",
]

def run_nuclei(target, cookie_header=None):
    findings = []
    targets_file = None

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
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-or",
            "-timeout", "5",
            "-retries", "0",
            "-c", "10",
            "-rl", "50",
            "-s", "low,medium,high,critical",
            "-etags", "intrusive,dos,fuzz,oast",
        ]

        if isinstance(target, (list, tuple, set)):
            targets = [item for item in target if item]
            if not targets:
                return {
                    "ok": False,
                    "findings": findings,
                    "error": "No targets provided for Nuclei scan.",
                    "stderr": ""
                }
            targets_file = tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                delete=False,
                suffix=".txt"
            )
            targets_file.write("\n".join(targets))
            targets_file.close()
            command.extend(["-l", targets_file.name])
        else:
            command.extend(["-u", target])

        if cookie_header:
            command.extend(["-H", f"Cookie: {cookie_header}"])

        templates_path = Path.home() / "nuclei-templates"
        if templates_path.exists():
            selected_templates = [
                str(templates_path / template_path)
                for template_path in FAST_TEMPLATE_PATHS
                if (templates_path / template_path).exists()
            ]

            if selected_templates:
                for template_path in selected_templates:
                    command.extend(["-t", template_path])
            else:
                command.extend(["-tags", "ojs,pkp,pkp-lib,misconfig,exposure"])
        else:
            command.extend(["-tags", "ojs,pkp,pkp-lib,misconfig,exposure"])

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60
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
            "error": "Nuclei scan timeout. The target may be slow or blocking scanner requests.",
            "stderr": ""
        }

    except Exception as e:
        return {
            "ok": False,
            "findings": findings,
            "error": str(e),
            "stderr": ""
        }
    finally:
        if targets_file:
            try:
                os.unlink(targets_file.name)
            except OSError:
                pass
