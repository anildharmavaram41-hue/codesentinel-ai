import json
import subprocess
import sys
import tempfile
from pathlib import Path


def scan_python_source(filename, source):
    """Scan a Python source snapshot using Bandit."""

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

        findings = []

        for issue in report["results"]:
            findings.append({
                "file": filename,
                "line": issue["line_number"],
                "severity": issue["issue_severity"],
                "confidence": issue["issue_confidence"],
                "rule": issue["test_id"],
                "issue": issue["test_name"]
            })

        if result.returncode == 1 and not findings:
            raise RuntimeError("Bandit did not complete successfully.")

        return findings
