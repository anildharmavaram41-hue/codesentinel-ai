import subprocess
import sys
from collections import Counter

from security_scanner import scan_python_source


def run_git(arguments):
    """Execute a Git command and return its output."""

    result = subprocess.run(
        ["git", *arguments],
        capture_output=True,
        check=True,
        timeout=30
    )

    return result.stdout


def get_git_diff():
    """Retrieve staged code changes."""

    return run_git([
        "diff",
        "--cached",
        "--no-ext-diff",
        "--no-textconv"
    ]).decode("utf-8", errors="replace")


def get_changed_files():
    """Identify staged Python files."""

    output = run_git([
        "diff",
        "--cached",
        "--name-only",
        "--diff-filter=ACMR",
        "-z"
    ])

    files = output.decode("utf-8").split("\0")

    return [
        file for file in files
        if file.endswith(".py")
    ]


def main():
    print("=" * 55)
    print("CodeSentinel AI - Automated Security Review")
    print("=" * 55)

    changed_files = get_changed_files()

    if not changed_files:
        print("No staged Python files found.")
        return

    print(f"\nPython files detected: {len(changed_files)}")

    all_findings = []

    for filename in changed_files:
        print(f"Scanning: {filename}")

        source = run_git(["cat-file", "blob", f":{filename}"])

        findings = scan_python_source(filename, source)

        all_findings.extend(findings)

    severity_counts = Counter(
        issue["severity"] for issue in all_findings
    )

    print("\n" + "=" * 55)
    print("SECURITY REVIEW SUMMARY")
    print("=" * 55)

    print(f"Files scanned: {len(changed_files)}")
    print(f"Total findings: {len(all_findings)}")
    print(f"High: {severity_counts['HIGH']}")
    print(f"Medium: {severity_counts['MEDIUM']}")
    print(f"Low: {severity_counts['LOW']}")

    for issue in all_findings:
        print(f"\n[{issue['severity']}] {issue['rule']}")
        print(f"File: {issue['file']}")
        print(f"Line: {issue['line']}")
        print(f"Issue: {issue['issue']}")
        print(f"Confidence: {issue['confidence']}")

    if not all_findings:
        print("\nNo issues detected by Bandit.")

    if "--ai" in sys.argv and all_findings:
        print("\n" + "=" * 55)
        print("AI-POWERED SECURITY RECOMMENDATIONS")
        print("=" * 55)

        try:
            from ai_reviewer import review_findings

            ai_report = review_findings(all_findings)

            print("\nAI Summary:")
            print(ai_report["summary"])

            print("\nRecommendations:")

            for number, recommendation in enumerate(
                ai_report["recommendations"], start=1
            ):
                print(f"{number}. {recommendation}")

        except Exception as error:
            print("AI review temporarily unavailable.")
            print("Error type:", type(error).__name__)
            print("Status code:", getattr(error, "code", "N/A"))
            print("Bandit findings remain available.")

    print("\nReview completed.")


if __name__ == "__main__":
    main()
