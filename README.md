# 🛡️ CodeSentinel AI

### AI-Powered Automated Code Review & Security Analysis

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![Gemini](https://img.shields.io/badge/AI-Google%20Gemini-4285F4?logo=google)
![Bandit](https://img.shields.io/badge/Security-Bandit-orange)
![GitHub Actions](https://img.shields.io/badge/CI%2FCD-GitHub%20Actions-2088FF?logo=githubactions)
![Tests](https://github.com/anildharmavaram41-hue/codesentinel-ai/actions/workflows/tests.yml/badge.svg?branch=main)
![License](https://img.shields.io/badge/License-MIT-green)

CodeSentinel AI is an automated security review tool
that combines static code analysis, secret detection,
and AI-powered security recommendations.

It integrates directly with GitHub pull requests,
helping developers identify potential security issues
and receive actionable recommendations during development.

[Live Demonstration](https://github.com/anildharmavaram41-hue/codesentinel-ai/pull/3) |
[GitHub Actions](https://github.com/anildharmavaram41-hue/codesentinel-ai/actions)

---

## 🎯 Problem Statement

Manual code reviews can be time-consuming, and security
issues such as hardcoded credentials, weak cryptographic
algorithms, and insecure coding practices may go unnoticed.

Traditional static analysis tools identify potential issues,
but their findings may be difficult for developers to interpret.

CodeSentinel AI addresses this problem by combining
deterministic security scanning with AI-generated
explanations and practical remediation recommendations.

---

## 🚀 Key Features

| Feature | Description |
|---|---|
| Static Security Analysis | Detects potential Python security issues using Bandit |
| Secret Detection | Six custom credential detection rules |
| Credential Redaction | Masks detected sensitive lines while preserving line numbering |
| AI-Powered Review | Generates grounded security recommendations using Gemini |
| Git Integration | Reviews staged files and pull request snapshots |
| CI/CD Automation | Automatically triggers eligible security reviews through GitHub Actions |
| Automated PR Comments | Publishes structured security reports directly on pull requests |
| Duplicate Prevention | Updates an existing bot comment instead of repeatedly creating new comments |
| Source Navigation | Provides clickable links to affected source code lines |
| AI Reliability | API retries, structured JSON responses and error handling |
| Automated Testing | 16 automated tests with GitHub Actions integration |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Developer] --> B[Git Staged Changes]
    A --> C[GitHub Pull Request]

    B --> D[Local CLI Reviewer]
    C --> E[Static Review Workflow]

    D --> F[Security Scanner]
    E --> F

    F --> G[Bandit Scanner]
    F --> H[Custom Secret Scanner]

    G --> I[Combined Security Findings]
    H --> I

    I --> J[Static Security Report]
    H --> K[Credential Redaction Capability]

    E --> L[Trusted AI Review Workflow]
    L --> M[Rescan PR Snapshot]
    M --> N[Grounded Security Metadata]
    N --> O[Google Gemini API]
    O --> P[Validated AI Response]
    P --> Q[Markdown Report Formatter]
    Q --> R[GitHub REST API]
    R --> S[Create or Update PR Comment]

    C --> T[Automated Testing Workflow]
    T --> U[16 Automated Tests]
```

The AI workflow independently scans the pull request
snapshot using trusted reviewer code.

Only scanner metadata is transmitted to Gemini.
Raw source code and detected credential values are
not included in the AI request.

The redaction module is available independently.
Redacted source is not currently transmitted to Gemini.

---

## ⚙️ How It Works

1. A developer stages Python changes or creates an
   eligible GitHub pull request.

2. CodeSentinel retrieves the relevant Git file snapshots.

3. Bandit performs static security analysis.

4. The custom secret scanner detects potential credentials.

5. Findings are combined and categorized by severity.

6. Gemini receives grounded rule descriptions,
   scanner names, severity levels and occurrence counts.

7. AI-generated recommendations are validated.

8. A structured Markdown security report is generated.

9. GitHub publishes or updates the existing PR review comment.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Core application development |
| Bandit | Static application security testing |
| Google Gemini | AI-powered security recommendations |
| Google Gen AI SDK | AI API integration |
| Regular Expressions | Credential pattern detection |
| Git | Source snapshot and change analysis |
| GitHub REST API | Automated pull request comments |
| GitHub Actions | CI/CD and workflow automation |
| unittest | Automated testing |
| unittest.mock | Mocking external API responses |
| python-dotenv | Local environment configuration |
| Mermaid | System architecture documentation |

---

## 🔐 Secret Detection

CodeSentinel includes six custom secret detection rules.

| Rule | Detection | Severity |
|---|---|---|
| S101 | Potential GitHub access token | High |
| S102 | Potential AWS access key identifier | Medium |
| S103 | Potential Google API key | High |
| S104 | Potential hardcoded credential | High |
| S105 | Potential Slack access token | High |
| S106 | Potential private key | High |

### Redaction Example

Before redaction, using a synthetic credential:

```python
username = "demo_user"
password = "FAKE_DEMO_VALUE"
port = 8080
```

After redaction:

```python
username = "demo_user"
# [REDACTED SENSITIVE CONTENT]
port = 8080
```

Detected credential values are excluded from the
scanner's returned findings.

Pattern-based detection may produce false positives
and cannot guarantee detection of every secret.

---

## 🤖 AI Grounding

CodeSentinel uses scanner metadata to ground AI-generated
security recommendations.

Rather than sending only a rule identifier, the AI reviewer
provides its verified description and scanner information.

Example AI input:

```json
{
  "rule": "S104",
  "scanner": "CodeSentinel Secret Scanner",
  "description": "Potential hardcoded credential",
  "severity": "HIGH",
  "count": 1
}
```

This approach helps reduce incorrect rule interpretations
while minimizing unnecessary token usage and avoiding
source code transmission.

The AI reviewer also attempts to consolidate overlapping
recommendations from different scanners.

AI responses remain advisory and require human verification.

---

## 📊 Live Demonstration

CodeSentinel was tested against a dedicated pull request
containing intentionally insecure Python examples and
synthetic credentials.

### Verified Security Results

| Metric | Result |
|---|---:|
| Python files scanned | 1 |
| Total findings | 4 |
| Bandit findings | 3 |
| Secret alerts | 1 |
| High severity | 2 |
| Medium severity | 0 |
| Low severity | 2 |

### Detected Findings

| Severity | Rule | Description |
|---|---|---|
| 🔴 High | S104 | Potential hardcoded credential |
| 🔴 High | B324 | Weak cryptographic hashing |
| 🟡 Low | B311 | Insecure random number generation |
| 🟡 Low | B105 | Hardcoded password |

S104 and B105 refer to the same demonstration credential.
Four findings do not necessarily represent four distinct
vulnerabilities.

### AI Recommendations

- Verify potential credential exposure and use secure
  credential storage.
- Review hashing algorithms for appropriate cryptographic
  strength.
- Use cryptographically secure random generation where
  required.

### View the Actual Report

[View Automated Security Report](https://github.com/anildharmavaram41-hue/codesentinel-ai/pull/3#issuecomment-7586066651)

The demonstration pull request is intentionally kept
open and must not be merged or deployed.

---

## 📁 Project Structure

```text
codesentinel-ai/
│
├── .github/
│   └── workflows/
│       ├── codesentinel.yml
│       ├── codesentinel-ai.yml
│       └── tests.yml
│
├── review.py
├── pr_review.py
├── security_scanner.py
├── secret_scanner.py
├── ai_reviewer.py
├── github_comment.py
├── test_codesentinel.py
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

| Module | Responsibility |
|---|---|
| review.py | Local staged-file security review |
| pr_review.py | Pull request snapshot analysis |
| security_scanner.py | Combined Bandit and secret scanning |
| secret_scanner.py | Credential detection and redaction |
| ai_reviewer.py | Grounded Gemini security recommendations |
| github_comment.py | Markdown report generation and publishing |
| test_codesentinel.py | Automated test suite |

---

## 💻 Installation

### Prerequisites

- Python 3.12
- Git
- Google Gemini API key, if AI analysis is required

### 1. Clone the repository

```bash
git clone https://github.com/anildharmavaram41-hue/codesentinel-ai.git
cd codesentinel-ai
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Windows Command Prompt:

```cmd
.venv\Scripts\activate
```

Linux / macOS:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure AI integration (optional)

Create a `.env` file in the repository root.

```env
GEMINI_API_KEY=your_api_key_here
```

Obtain an API key from:

https://aistudio.google.com/apikey

Never commit API keys or the `.env` file to GitHub.

Static security scanning does not require a Gemini API key.

---

## 🔧 Usage

### Local Staged-File Review

Stage a Python file:

```bash
git add example.py
```

Run static security analysis:

```bash
python review.py
```

Run security analysis with AI recommendations:

```bash
python review.py --ai
```

### Pull Request Review

Compare two Git references:

```bash
python pr_review.py main feature/my-branch
```

Enable AI recommendations:

```bash
python pr_review.py main feature/my-branch --ai
```

Replace `feature/my-branch` with an existing branch
or commit reference.

The reviewer scans changed Python file snapshots rather
than executing their application code.

---

## 🔄 GitHub Actions Integration

CodeSentinel uses three independent workflows.

| Workflow | Responsibility |
|---|---|
| codesentinel.yml | Static pull request security analysis |
| codesentinel-ai.yml | Grounded AI analysis and PR comment publishing |
| tests.yml | Automated test execution |

### Configuration

For a personal GitHub repository:

1. Enable GitHub Actions.

2. Navigate to Settings > Environments.

3. Create an environment named `codesentinel-ai`.

4. Add an environment secret named `GEMINI_API_KEY`.

5. Restrict the environment to the trusted `main` branch.

6. Ensure repository policy permits the workflow's
   requested pull request write permission.

7. Create a same-repository pull request targeting `main`.

The automated security and AI workflows currently restrict
execution to eligible pull requests from the repository owner.

The automated testing workflow runs on pushes to `main`,
feature branches, and pull requests targeting `main`.

Fork-based AI reviews are intentionally unsupported
in the current implementation.

---

## 🧪 Automated Testing

CodeSentinel contains 16 automated tests covering its
core application components.

| Test Category | Tests |
|---|---:|
| Secret detection and redaction | 4 |
| Combined security scanner | 2 |
| AI reviewer and metadata privacy | 5 |
| Markdown report formatter | 4 |
| GitHub comment publishing | 1 |
| **Total** | **16** |

Run the test suite:

```bash
python -m unittest -v test_codesentinel
```

### Verified Results

```text
Ran 16 tests
OK
```

| Environment | Passed | Failed |
|---|---:|---:|
| Local development | 16 | 0 |
| GitHub Actions | 16 | 0 |

External Gemini and GitHub API responses are mocked
during automated tests.

The scanner integration tests use the real local Bandit
scanner.

No Gemini API key or external AI API calls are required
to execute the test suite.

---

## 🔒 Security Design

Security-conscious design decisions include:

- Separate static and AI review workflows.
- Trusted reviewer code in privileged workflows.
- Read-only permissions for static analysis and tests.
- Restricted same-repository AI review execution.
- No execution of PR application code in the security
  review workflows.
- Git commit snapshot verification.
- No raw source code in Gemini requests.
- Environment-based API key storage.
- HTTPS communication with the GitHub REST API.
- Markdown escaping of report text.
- AI response structure validation.
- Existing bot comment identification and updating.
- API retries and execution timeouts.

The independent test workflow executes project tests
with read-only permissions and without configured AI secrets.

These measures reduce risk but do not constitute
a formal security audit.

---

## ⚠️ Current Limitations

- Static analysis currently supports Python files only.
- Secret detection is pattern-based and may miss credentials.
- AI analysis relies on scanner metadata rather than
  complete source code understanding.
- AI-generated recommendations may contain inaccuracies.
- Multiple scanners may flag the same underlying issue.
- Successful security workflow execution does not mean
  that the reviewed code is free of vulnerabilities.
- Security findings currently do not automatically block merges.
- Unusual file names may affect text-based report parsing.
- Automated tests cover core functionality, not every
  possible edge case.
- Two reviewed low-severity Bandit warnings associated
  with subprocess usage remain unsuppressed.

---

## 🔮 Future Improvements

- Support for additional programming languages.
- Structured JSON reporting between pipeline components.
- More advanced secret detection.
- Configurable security policies and severity thresholds.
- Inline pull request review comments.
- Historical security analytics.
- Improved AI response evaluation.
- Additional automated tests and edge-case coverage.

---

## 📚 Engineering Concepts Demonstrated

- AI API integration and prompt engineering
- Grounded AI recommendations
- Static application security testing
- Secure credential handling
- Modular Python architecture
- Git-based source analysis
- REST API integration
- CI/CD automation
- Automated testing and mocking
- Error handling and retry mechanisms
- Security-conscious software development

---

## 👨‍💻 Author

**Anil Dharmavaram**

Computer Science and Engineering Graduate

Interested in software engineering, AI-powered developer
tools, automation, and secure application development.

[GitHub Profile](https://github.com/anildharmavaram41-hue)

---

## 📄 License

This project is licensed under the MIT License.

See [LICENSE](LICENSE) for details.

---

If you find this project useful, consider giving
the repository a ⭐.
