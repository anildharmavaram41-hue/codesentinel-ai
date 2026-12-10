import os
import json
import re
from pathlib import Path
from http.client import HTTPSConnection
from urllib.parse import quote


MARKER = "<!-- codesentinel-ai-review -->"

RULE_NAMES = {
    "B324": "Weak cryptographic hashing",
    "B311": "Insecure random number generation",
    "B105": "Hardcoded password",
    "B106": "Hardcoded password argument",
    "B107": "Hardcoded password default",
    "B310": "Potentially unsafe URL handling",
    "B404": "Subprocess import",
    "B603": "Subprocess execution",
    "B607": "Partial executable path",
    "B602": "Subprocess with shell enabled",
    "S101": "Potential GitHub access token",
    "S102": "Potential AWS access key identifier",
    "S103": "Potential Google API key",
    "S104": "Potential hardcoded credential",
    "S105": "Potential Slack access token",
    "S106": "Potential private key"
}

SEVERITY_ICONS = {
    "HIGH": "🔴",
    "MEDIUM": "🟠",
    "LOW": "🟡"
}


def github_api(method, endpoint, payload=None):
    """Communicate securely with the GitHub REST API."""

    token = os.environ["GITHUB_TOKEN"]

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "X-GitHub-Api-Version": "2026-03-10",
        "User-Agent": "CodeSentinel-AI"
    }

    body = (
        json.dumps(payload)
        if payload is not None
        else None
    )

    connection = HTTPSConnection(
        "api.github.com",
        timeout=30
    )

    try:
        connection.request(
            method,
            endpoint,
            body=body,
            headers=headers
        )

        response = connection.getresponse()
        data = response.read()

        if not 200 <= response.status < 300:
            raise RuntimeError(
                f"GitHub API returned HTTP {response.status}"
            )

        return json.loads(data)

    finally:
        connection.close()


def safe_text(value):
    """Escape text before inserting it into Markdown."""

    value = " ".join(str(value).split())

    return re.sub(
        r"[\\`*_{}\[\]()#+.!|~<>@&]",
        lambda match: f"&#{ord(match.group())};",
        value
    )


def format_report(report, repository, head_sha):
    """Convert scanner output into a readable GitHub report."""

    _, separator, security_section = report.partition(
        "\nPULL REQUEST SECURITY SUMMARY\n"
    )

    if not separator:
        raise ValueError("Security summary not found.")

    security_section, _, ai_section = security_section.partition(
        "\nAI-POWERED PR RECOMMENDATIONS\n"
    )

    metrics = {}

    for label in [
        "Files scanned",
        "Total findings",
        "High",
        "Medium",
        "Low"
    ]:
        match = re.search(
            rf"^{re.escape(label)}: (\d+)$",
            security_section,
            re.MULTILINE
        )

        if not match:
            raise ValueError("Incomplete security report.")

        metrics[label] = int(match.group(1))

    findings = re.findall(
        r"^\[(HIGH|MEDIUM|LOW)\] "
        r"([BS]\d+) - (.+):(\d+)$",
        security_section,
        re.MULTILINE
    )

    if len(findings) != metrics["Total findings"]:
        raise ValueError("Security finding count mismatch.")

    secret_count = sum(
        1 for finding in findings
        if finding[1].startswith("S")
    )

    bandit_count = sum(
        1 for finding in findings
        if finding[1].startswith("B")
    )

    if metrics["High"] > 0:
        status = "🔴 High severity findings detected"
    elif metrics["Medium"] > 0:
        status = "🟠 Medium severity findings detected"
    elif metrics["Low"] > 0:
        status = "🟡 Low severity findings detected"
    else:
        status = "🟢 No security findings detected"

    lines = [
        MARKER,
        "## 🛡️ CodeSentinel AI - Security Review",
        "",
        f"**Review status:** {status}",
        "",
        f"**Reviewed commit:** `{head_sha[:12]}`",
        "",
        "### 📊 Security Summary",
        "",
        "| Metric | Result |",
        "|---|---:|",
        f"| Files scanned | {metrics['Files scanned']} |",
        f"| Total findings | {metrics['Total findings']} |",
        f"| Bandit findings | {bandit_count} |",
        f"| 🔐 Secret alerts | {secret_count} |",
        f"| 🔴 High | {metrics['High']} |",
        f"| 🟠 Medium | {metrics['Medium']} |",
        f"| 🟡 Low | {metrics['Low']} |",
        "",
        "### 🔍 Security Findings",
        ""
    ]

    if findings:
        lines.extend([
            "| Severity | Rule | Description | Location |",
            "|---|---|---|---|"
        ])

        for severity, rule, filename, line in findings[:50]:
            icon = SEVERITY_ICONS[severity]

            description = RULE_NAMES.get(
                rule,
                "Potential security issue"
            )

            source_url = (
                f"https://github.com/{repository}/blob/"
                f"{head_sha}/{quote(filename, safe='/')}"
                f"#L{line}"
            )

            location = (
                f"[{safe_text(filename)}:{line}]"
                f"({source_url})"
            )

            lines.append(
                f"| {icon} {severity.title()} "
                f"| {rule} "
                f"| {description} "
                f"| {location} |"
            )

        if len(findings) > 50:
            lines.append("")
            lines.append(
                "Additional findings are available "
                "in the workflow logs."
            )

    else:
        lines.append(
            "✅ No potential security issues "
            "were identified by the scanners."
        )

    if secret_count:
        lines.extend([
            "",
            "### 🔐 Secret Detection Notice",
            "",
            f"{secret_count} potential secret alert(s) detected.",
            "",
            "Detected credential values are excluded "
            "from the findings.",
            "",
            "Verify the alerts and rotate any exposed "
            "credentials."
        ])

    lines.extend([
        "",
        "### 🤖 AI-Powered Recommendations",
        ""
    ])

    ai_match = re.search(
        r"^AI Summary:\s*\n(.*?)"
        r"^Recommendations:\s*\n(.*?)"
        r"(?=^Pull request analysis completed\.|\Z)",
        ai_section,
        re.MULTILINE | re.DOTALL
    )

    if ai_match:
        summary = ai_match.group(1).strip()

        recommendations = re.findall(
            r"^\d+\.\s+(.+)$",
            ai_match.group(2),
            re.MULTILINE
        )

        lines.extend([
            "**AI Summary**",
            "",
            safe_text(summary[:1500]),
            "",
            "**Recommended Actions**",
            ""
        ])

        for number, recommendation in enumerate(
            recommendations[:10],
            start=1
        ):
            lines.append(
                f"{number}. "
                f"{safe_text(recommendation[:800])}"
            )

    elif not findings:
        lines.append(
            "AI analysis was not required because "
            "no security findings were detected."
        )

    else:
        lines.append(
            "AI recommendations are currently unavailable. "
            "Please review the static security findings."
        )

    lines.extend([
        "",
        "---",
        "",
        "**Powered by:** Bandit · CodeSentinel Secret Scanner "
        "· Google Gemini · GitHub Actions",
        "",
        "*Automatically generated by CodeSentinel AI. "
        "Findings and AI recommendations require human verification.*"
    ])

    return "\n".join(lines)


def publish_review():
    """Create or update a pull request security report."""

    repository = os.environ["GITHUB_REPOSITORY"]
    pr_number = int(os.environ["PR_NUMBER"])
    head_sha = os.environ["HEAD_SHA"]

    endpoint = f"/repos/{repository}"

    pr = github_api(
        "GET",
        f"{endpoint}/pulls/{pr_number}"
    )

    if (
        pr["state"] != "open"
        or pr["head"]["sha"] != head_sha
        or pr["base"]["ref"] != "main"
        or not pr["head"]["repo"]
        or pr["head"]["repo"]["full_name"] != repository
    ):
        print("Skipping outdated or ineligible review.")
        return

    report = Path("ai-report.txt").read_text(
        encoding="utf-8"
    )

    body = format_report(
        report,
        repository,
        head_sha
    )

    comments_endpoint = (
        f"{endpoint}/issues/{pr_number}/comments"
    )

    page = 1

    while True:
        comments = github_api(
            "GET",
            f"{comments_endpoint}?per_page=100&page={page}"
        )

        for comment in comments:
            if (
                comment["user"]["login"]
                == "github-actions[bot]"
                and (comment["body"] or "").startswith(MARKER)
            ):
                github_api(
                    "PATCH",
                    f"{endpoint}/issues/comments/{comment['id']}",
                    {"body": body}
                )

                print("Existing PR review updated.")
                return

        if len(comments) < 100:
            break

        page += 1

    github_api(
        "POST",
        comments_endpoint,
        {"body": body}
    )

    print("Security review posted successfully.")


if __name__ == "__main__":
    publish_review()
