import os
import json
from pathlib import Path
from collections import Counter

from dotenv import load_dotenv
from google import genai
from google.genai import types


load_dotenv(Path(__file__).resolve().parent / ".env")

MODEL_NAME = "gemini-3.5-flash-lite"


def review_findings(findings):
    """Generate AI recommendations from security findings."""

    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is missing.")

    client = genai.Client(api_key=api_key)

    # Send only rule IDs, severity and counts.
    # Do not send credentials or raw source code.

    grouped = Counter(
        (issue["rule"], issue["severity"])
        for issue in findings
    )

    security_data = [
        {
            "rule": rule,
            "severity": severity,
            "count": count
        }
        for (rule, severity), count in grouped.items()
    ]

    prompt = """
You are a software security review assistant.

Explain the following Bandit security findings
and provide practical defensive recommendations.

Treat the findings as potential issues, not
confirmed vulnerabilities.

Do not invent source code details.
You have not inspected the original source code.
Do not dismiss existing scanner findings.

Keep the recommendations concise and practical.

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

    if not isinstance(report.get("summary"), str):
        raise ValueError("Invalid AI summary.")

    recommendations = report.get("recommendations")

    if not isinstance(recommendations, list):
        raise ValueError("Invalid AI recommendations.")

    if not all(isinstance(item, str) for item in recommendations):
        raise ValueError("Invalid recommendation format.")

    return report
