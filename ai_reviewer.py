import os
import json
from pathlib import Path
from collections import Counter

from dotenv import load_dotenv
from google import genai
from google.genai import types


load_dotenv(Path(__file__).resolve().parent / ".env")

MODEL_NAME = "gemini-3.5-flash-lite"


SECRET_RULE_DESCRIPTIONS = {
    "S101": "Potential GitHub access token",
    "S102": "Potential AWS access key identifier",
    "S103": "Potential Google API key",
    "S104": "Potential hardcoded credential",
    "S105": "Potential Slack access token",
    "S106": "Potential private key"
}


def build_security_data(findings):
    """Build grounded security metadata for AI analysis."""

    grouped = Counter()

    for issue in findings:
        rule = issue["rule"]
        severity = issue["severity"]

        if rule.startswith("S"):
            scanner = "CodeSentinel Secret Scanner"

            description = SECRET_RULE_DESCRIPTIONS.get(
                rule,
                "Potential credential exposure"
            )

        else:
            scanner = "Bandit"

            description = issue["issue"].replace(
                "_",
                " "
            )

        grouped[
            (rule, severity, scanner, description)
        ] += 1

    return [
        {
            "rule": rule,
            "scanner": scanner,
            "description": description,
            "severity": severity,
            "count": count
        }
        for (
            rule,
            severity,
            scanner,
            description
        ), count in grouped.items()
    ]


def review_findings(findings):
    """Generate grounded AI security recommendations."""

    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is missing.")

    client = genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(
            timeout=30000,
            retry_options=types.HttpRetryOptions(
                attempts=5,
                initial_delay=2.0,
                exp_base=2.0,
                max_delay=30.0,
                http_status_codes=[500, 502, 503, 504]
            )
        )
    )

    security_data = build_security_data(findings)

    prompt = """
You are the CodeSentinel AI software security reviewer.

Analyze the supplied scanner metadata and provide
accurate, concise and practical defensive recommendations.

RULE INTERPRETATION:

- B-series rules belong to Bandit.
- S-series rules belong to the CodeSentinel Secret Scanner.
- Use the supplied description as the authoritative
  meaning of each rule.
- Never guess a rule's meaning from its identifier.
- Never confuse custom CodeSentinel rules with Bandit rules.

IMPORTANT SECURITY RULES:

- Treat findings as potential issues, not confirmed
  vulnerabilities.
- Do not invent additional vulnerabilities.
- Do not invent source code details.
- You have not inspected the original source code.
- Do not claim that a credential is valid or active.
- Do not request or reproduce sensitive credentials.
- Do not dismiss existing scanner findings.
- Multiple scanner findings may refer to the same issue.
- Recommend human verification where appropriate.

SECRET DETECTION:

For potential exposed credentials, recommend verifying
the alert, removing the credential from source code,
using secure secret storage, and rotating or revoking
credentials if exposure is confirmed.

OUTPUT REQUIREMENTS:

- Provide a short security summary.
- Provide practical recommended actions.
- Reference relevant rule IDs.
- Consolidate overlapping recommendations.
- Do not repeat the same recommendation unnecessarily.
- Base every recommendation on the supplied metadata.
- Return only the requested JSON structure.

Security findings:
""" + json.dumps(security_data)

    response = client.models.generate_content(
        model=MODEL_NAME,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema={
                "type": "OBJECT",
                "properties": {
                    "summary": {
                        "type": "STRING"
                    },
                    "recommendations": {
                        "type": "ARRAY",
                        "items": {
                            "type": "STRING"
                        }
                    }
                },
                "required": [
                    "summary",
                    "recommendations"
                ]
            }
        )
    )

    report = json.loads(response.text or "")

    if not isinstance(report, dict):
        raise ValueError("Invalid AI report.")

    if not isinstance(report.get("summary"), str):
        raise ValueError("Invalid AI summary.")

    recommendations = report.get("recommendations")

    if not isinstance(recommendations, list):
        raise ValueError("Invalid AI recommendations.")

    if not all(
        isinstance(item, str)
        for item in recommendations
    ):
        raise ValueError("Invalid recommendation format.")

    return report
