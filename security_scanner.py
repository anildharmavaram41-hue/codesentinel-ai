import json
import subprocess
import sys
import tempfile

from pathlib import Path
from secret_scanner import detect_and_redact


def scan_python_source(filename, source):
    """Scan Python source for security issues and secrets."""

    findings = []

    # Run secret detection.
    secret_findings, _ = detect_and_redact(
        filename,
        source
    )

    findings.extend(secret_findings)

    # Run Bandit security analysis.
    with tempfile.TemporaryDirectory() as directory:
        source_file = Path(directory) / "source.py"
        source_file.write_bytes(source)

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "bandit",
                str(source_file),
                "-f",
                "json"
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60
        )

        if result.returncode not in (0, 1):
            raise RuntimeError("Bandit execution failed.")

        report = json.loads(result.stdout)

        if report.get("errors"):
            raise RuntimeError("Bandit reported scanning errors.")

        bandit_findings = []

        for issue in report["results"]:
            bandit_findings.append({
                "file": filename,
                "line": issue["line_number"],
                "severity": issue["issue_severity"],
                "confidence": issue["issue_confidence"],
                "rule": issue["test_id"],
                "issue": issue["test_name"]
            })

        if result.returncode == 1 and not bandit_findings:
            raise RuntimeError("Bandit did not complete successfully.")

        findings.extend(bandit_findings)

    return findings
