import json
import unittest

from types import SimpleNamespace
from unittest.mock import patch

from secret_scanner import detect_and_redact
from security_scanner import scan_python_source
from ai_reviewer import build_security_data, review_findings
from github_comment import format_report, publish_review


REPOSITORY = "anildharmavaram41-hue/codesentinel-ai"
HEAD_SHA = "a" * 40


def sample_finding():
    return {
        "file": "test.py",
        "line": 1,
        "rule": "S104",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "issue": "Potential hardcoded credential"
    }


def sample_report():
    return (
        "\nPULL REQUEST SECURITY SUMMARY\n"
        "Files scanned: 1\n"
        "Total findings: 2\n"
        "High: 1\n"
        "Medium: 0\n"
        "Low: 1\n"
        "[HIGH] S104 - test.py:1\n"
        "[LOW] B105 - test.py:1\n"
    )


class TestSecretScanner(unittest.TestCase):

    def test_hardcoded_credential(self):
        value = "FAKE_DEMO_123"
        source = "pass" + "word = " + repr(value)

        findings, redacted = detect_and_redact(
            "test.py",
            source
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "S104")
        self.assertNotIn(value, redacted)
        self.assertNotIn(value, str(findings))

    def test_clean_source(self):
        source = "port = 8080\n"

        findings, redacted = detect_and_redact(
            "test.py",
            source
        )

        self.assertEqual(findings, [])
        self.assertEqual(redacted, source)

    def test_provider_tokens(self):
        source = "\n".join([
            "ghp_" + "A" * 36,
            "AKIA" + "B" * 16,
            "AIza" + "C" * 35,
            "xoxb-" + "D" * 20
        ])

        findings, redacted = detect_and_redact(
            "test.py",
            source
        )

        self.assertEqual(
            [item["rule"] for item in findings],
            ["S101", "S102", "S103", "S105"]
        )

        self.assertEqual(
            redacted.count("[REDACTED SENSITIVE CONTENT]"),
            4
        )

    def test_private_key_redaction(self):
        source = "\n".join([
            "-----BEGIN " + "PRIVATE KEY-----",
            "FAKE_KEY_CONTENT",
            "-----END " + "PRIVATE KEY-----",
            "port = 8080"
        ])

        findings, redacted = detect_and_redact(
            "test.py",
            source
        )

        self.assertEqual(findings[0]["rule"], "S106")
        self.assertNotIn("FAKE_KEY_CONTENT", redacted)
        self.assertIn("port = 8080", redacted)

        self.assertEqual(
            len(source.splitlines()),
            len(redacted.splitlines())
        )


class TestSecurityScanner(unittest.TestCase):

    def test_combined_findings(self):
        source = (
            "pass" + "word = " + repr("FAKE_DEMO_123")
        ).encode()

        findings = scan_python_source(
            "test.py",
            source
        )

        rules = {item["rule"] for item in findings}

        self.assertIn("S104", rules)
        self.assertIn("B105", rules)
        self.assertNotIn("FAKE_DEMO_123", str(findings))

    def test_clean_python_source(self):
        findings = scan_python_source(
            "test.py",
            b"port = 8080\n"
        )

        self.assertEqual(findings, [])


class TestAIReviewer(unittest.TestCase):

    def test_custom_rule_description(self):
        data = build_security_data([sample_finding()])

        self.assertEqual(
            data[0]["description"],
            "Potential hardcoded credential"
        )

        self.assertEqual(
            data[0]["scanner"],
            "CodeSentinel Secret Scanner"
        )

    def test_duplicate_finding_grouping(self):
        data = build_security_data([
            sample_finding(),
            sample_finding()
        ])

        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["count"], 2)

    def test_metadata_privacy(self):
        finding = sample_finding()
        finding["source"] = "SENSITIVE_TEST_CONTENT"

        data = build_security_data([finding])
        serialized = json.dumps(data)

        self.assertNotIn("SENSITIVE_TEST_CONTENT", serialized)
        self.assertNotIn("test.py", serialized)

    @patch("ai_reviewer.genai.Client")
    @patch("ai_reviewer.os.getenv", return_value="mock-value")
    def test_valid_ai_response(self, mock_env, mock_client):
        expected = {
            "summary": "Potential hardcoded credential.",
            "recommendations": [
                "Verify and securely store credentials."
            ]
        }

        mock_client.return_value.models.generate_content.return_value = (
            SimpleNamespace(text=json.dumps(expected))
        )

        result = review_findings([sample_finding()])

        self.assertEqual(result, expected)

    @patch("ai_reviewer.genai.Client")
    @patch("ai_reviewer.os.getenv", return_value="mock-value")
    def test_invalid_ai_response(self, mock_env, mock_client):
        mock_client.return_value.models.generate_content.return_value = (
            SimpleNamespace(
                text='{"summary": 123, "recommendations": []}'
            )
        )

        with self.assertRaises(ValueError):
            review_findings([sample_finding()])


class TestReportFormatter(unittest.TestCase):

    def test_combined_report(self):
        result = format_report(
            sample_report(),
            REPOSITORY,
            HEAD_SHA
        )

        self.assertIn("| Total findings | 2 |", result)
        self.assertIn("| Bandit findings | 1 |", result)
        self.assertIn("| 🔐 Secret alerts | 1 |", result)
        self.assertIn("Secret Detection Notice", result)
        self.assertIn("Potential hardcoded credential", result)

    def test_source_location_link(self):
        result = format_report(
            sample_report(),
            REPOSITORY,
            HEAD_SHA
        )

        expected = (
            f"https://github.com/{REPOSITORY}/blob/"
            f"{HEAD_SHA}/test.py#L1"
        )

        self.assertIn(expected, result)

    def test_invalid_report(self):
        with self.assertRaises(ValueError):
            format_report(
                "Invalid report",
                REPOSITORY,
                HEAD_SHA
            )

    def test_finding_count_mismatch(self):
        report = sample_report().replace(
            "Total findings: 2",
            "Total findings: 5"
        )

        with self.assertRaises(ValueError):
            format_report(
                report,
                REPOSITORY,
                HEAD_SHA
            )


class TestGitHubPublishing(unittest.TestCase):

    @patch("github_comment.github_api")
    @patch(
        "github_comment.Path.read_text",
        return_value=sample_report()
    )
    @patch.dict("os.environ", {
        "GITHUB_REPOSITORY": REPOSITORY,
        "PR_NUMBER": "3",
        "HEAD_SHA": HEAD_SHA
    })
    def test_update_existing_comment(self, mock_read, mock_api):
        mock_api.side_effect = [
            {
                "state": "open",
                "head": {
                    "sha": HEAD_SHA,
                    "repo": {
                        "full_name": REPOSITORY
                    }
                },
                "base": {"ref": "main"}
            },
            [
                {
                    "id": 123,
                    "user": {
                        "login": "github-actions[bot]"
                    },
                    "body": "<!-- codesentinel-ai-review -->"
                }
            ],
            {}
        ]

        publish_review()

        last_call = mock_api.call_args_list[-1].args

        self.assertEqual(last_call[0], "PATCH")
        self.assertTrue(
            last_call[1].endswith("/issues/comments/123")
        )

        methods = [
            call.args[0]
            for call in mock_api.call_args_list
        ]

        self.assertNotIn("POST", methods)


if __name__ == "__main__":
    unittest.main()
