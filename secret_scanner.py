import re


SECRET_PATTERNS = [
    (
        "S101",
        "Potential GitHub access token",
        "HIGH",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}"
            r"|github_pat_[A-Za-z0-9_]{30,})\b"
        )
    ),
    (
        "S102",
        "Potential AWS access key identifier",
        "MEDIUM",
        re.compile(
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
        )
    ),
    (
        "S103",
        "Potential Google API key",
        "HIGH",
        re.compile(
            r"\bAIza[A-Za-z0-9_-]{35}\b"
        )
    ),
    (
        "S104",
        "Potential hardcoded credential",
        "HIGH",
        re.compile(
            r"""(?i)\b(?:[a-z0-9]+_)*(?:password|passwd|pwd|"""
            r"""api_key|apikey|secret_key|access_token|"""
            r"""client_secret|secret_access_key|auth_token|"""
            r"""private_key|token|secret)["']?\s*[:=]\s*"""
            r"""(?:"[^"\r\n]+"|'[^'\r\n]+')"""
        )
    ),
    (
        "S105",
        "Potential Slack access token",
        "HIGH",
        re.compile(
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
        )
    )
]


PRIVATE_KEY_START = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)

PRIVATE_KEY_END = re.compile(
    r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def detect_and_redact(filename, source):
    """Detect potential secrets and redact affected lines."""

    if isinstance(source, bytes):
        source = source.decode(
            "utf-8",
            errors="replace"
        )

    findings = []
    redacted_lines = []
    inside_private_key = False

    for line_number, line in enumerate(
        source.splitlines(keepends=True),
        start=1
    ):
        redact_line = False

        if PRIVATE_KEY_START.search(line):
            inside_private_key = True

            findings.append({
                "file": filename,
                "line": line_number,
                "severity": "HIGH",
                "confidence": "HIGH",
                "rule": "S106",
                "issue": "Potential private key"
            })

        if inside_private_key:
            redact_line = True

            if PRIVATE_KEY_END.search(line):
                inside_private_key = False

        for rule, description, severity, pattern in (
            SECRET_PATTERNS
        ):
            if pattern.search(line):
                findings.append({
                    "file": filename,
                    "line": line_number,
                    "severity": severity,
                    "confidence": "MEDIUM",
                    "rule": rule,
                    "issue": description
                })

                redact_line = True

        if redact_line:
            indentation = re.match(
                r"[ \t]*",
                line
            ).group()

            if line.endswith("\r\n"):
                ending = "\r\n"
            elif line.endswith("\n"):
                ending = "\n"
            elif line.endswith("\r"):
                ending = "\r"
            else:
                ending = ""

            redacted_lines.append(
                indentation
                + "# [REDACTED SENSITIVE CONTENT]"
                + ending
            )

        else:
            redacted_lines.append(line)

    return findings, "".join(redacted_lines)
