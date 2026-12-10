import argparse
from collections import Counter

from review import run_git
from security_scanner import scan_python_source


def resolve_commit(reference):
    """Resolve a Git reference to a commit hash."""

    return run_git([
        "rev-parse",
        "--verify",
        "--end-of-options",
        reference + "^{commit}"
    ]).decode().strip()


def get_pr_files(base, head):
    """Identify changed Python files."""

    output = run_git([
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--name-only",
        "--diff-filter=ACMR",
        "-z",
        f"{base}...{head}",
        "--"
    ])

    return [
        filename
        for filename in output.decode("utf-8").split("\0")
        if filename.endswith(".py")
    ]


def main():
    parser = argparse.ArgumentParser(
        description="CodeSentinel AI - Pull Request Reviewer"
    )

    parser.add_argument("base")
    parser.add_argument("head")

    parser.add_argument(
        "--ai",
        action="store_true",
        help="Enable AI-powered recommendations"
    )

    args = parser.parse_args()

    base = resolve_commit(args.base)
    head = resolve_commit(args.head)

    print("=" * 55)
    print("CodeSentinel AI - Pull Request Review")
    print("=" * 55)

    files = get_pr_files(base, head)

    print(f"\nChanged Python files: {len(files)}")

    findings = []

    for filename in files:
        print(f"Scanning: {filename}")

        source = run_git([
            "cat-file",
            "blob",
            f"{head}:{filename}"
        ])

        findings.extend(
            scan_python_source(filename, source)
        )

    counts = Counter(
        issue["severity"] for issue in findings
    )

    print("\nPULL REQUEST SECURITY SUMMARY")
    print("-" * 55)
    print(f"Files scanned: {len(files)}")
    print(f"Total findings: {len(findings)}")
    print(f"High: {counts['HIGH']}")
    print(f"Medium: {counts['MEDIUM']}")
    print(f"Low: {counts['LOW']}")

    for issue in findings:
        print(
            f"[{issue['severity']}] "
            f"{issue['rule']} - "
            f"{issue['file']}:{issue['line']}"
        )

    if args.ai and findings:
        print("\n" + "=" * 55)
        print("AI-POWERED PR RECOMMENDATIONS")
        print("=" * 55)

        try:
            from ai_reviewer import review_findings

            report = review_findings(findings)

            print("\nAI Summary:")
            print(report["summary"])

            print("\nRecommendations:")

            for number, recommendation in enumerate(
                report["recommendations"], start=1
            ):
                print(f"{number}. {recommendation}")

        except Exception as error:
            print("AI review temporarily unavailable.")
            print("Error type:", type(error).__name__)
            print("Status code:", getattr(error, "code", "N/A"))
            print("Static security findings remain available.")

    print("\nPull request analysis completed.")


if __name__ == "__main__":
    main()
