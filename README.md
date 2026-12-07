# Email OSINT Scanner

**An Email Intelligence and Domain Analysis Tool built with Python.**

Email OSINT Scanner is a Python-based tool designed to analyze email addresses and gather publicly available information through email validation, domain identification, DNS record analysis, email security policy inspection, and selected public account signals.

The project combines multiple analysis techniques into a single automated workflow and generates a structured text report containing the scan results.

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Project Workflow](#project-workflow)
- [System Architecture](#system-architecture)
- [Project Structure](#project-structure)
- [Technologies Used](#technologies-used)
- [Installation and Setup](#installation-and-setup)
- [Running the Project](#running-the-project)
- [Testing](#testing)
- [Generated Scan Report](#generated-scan-report)
- [Limitations](#limitations)
- [Responsible Usage](#responsible-usage)
- [Future Improvements](#future-improvements)
- [Author](#author)
- [Acknowledgements](#acknowledgements)

---

## Overview

Email addresses can provide useful technical information about their associated domains and publicly available online presence.

Email OSINT Scanner automates several analysis operations to collect and organize this information.

The scanner performs the following operations:

1. Validates the email address format.
2. Extracts the username and domain.
3. Identifies the email provider.
4. Performs DNS record analysis.
5. Extracts SPF and DMARC policy information.
6. Checks selected public account-related signals.
7. Generates a structured scan report.

The objective is to provide a simple, modular, and extensible email intelligence tool while maintaining clear distinctions between verified results, unavailable information, and inconclusive checks.

---

## Key Features

### 1. Email Validation

- Validates email address syntax using the `email-validator` library.
- Detects incorrectly formatted email addresses.
- Separates syntax validation from DNS analysis.

**Note:** Successful validation does not confirm that the mailbox exists.

### 2. Domain Analysis

Extracts information associated with the submitted email address:

- Username
- Domain name
- Email provider
- Provider classification
- Domain extension

### 3. DNS Analysis

Uses `dnspython` to retrieve and analyze DNS records.

Supported DNS checks include:

| Record Type | Purpose |
|---|---|
| MX | Identifies mail exchange servers. |
| IPv4 (A) | Retrieves IPv4 addresses. |
| IPv6 (AAAA) | Retrieves IPv6 addresses. |
| NS | Identifies authoritative name servers. |
| TXT | Retrieves text-based DNS records. |
| SPF | Extracts Sender Policy Framework information. |
| DMARC | Extracts Domain-based Message Authentication, Reporting and Conformance information. |

The scanner also handles different DNS outcomes, including missing records, nonexistent domains, timeouts, and DNS server errors.

### 4. SPF Analysis

Extracts information from available SPF records, including:

- SPF version
- Mechanisms
- Qualifiers
- Included domains
- IPv4 and IPv6 address ranges
- Redirect directives
- Other modifiers
- Final policy mechanism

The extracted information helps understand the domain's published email-sending policy.

### 5. DMARC Analysis

Analyzes available DMARC records and extracts:

- Policy (`p`)
- Subdomain policy (`sp`)
- Aggregate reporting addresses (`rua`)
- Forensic reporting addresses (`ruf`)
- Percentage (`pct`)
- Alignment settings (`adkim`, `aspf`)
- Failure reporting options (`fo`)
- Other available tags

### 6. Public Account Signal Checks

The scanner currently checks two public services.

**Gravatar**

- Uses the email address's SHA-256 hash.
- Queries the Gravatar public profile API.
- Identifies whether a matching public profile signal is available.

**GitHub**

- Uses GitHub's public commit search API.
- Searches for publicly available commits associated with the submitted author email.
- Identifies matching public commit metadata.

These checks provide public signals only and do not establish account ownership or identity.

### 7. Rate Limiting

Includes a custom rate-limiting manager.

- Maximum of 5 requests per platform.
- 60-second request window.
- Independent limits for different platforms.
- Uses Python's monotonic clock.
- Maintains request history in memory.

### 8. Automated Report Generation

Automatically generates a structured `.txt` report after a scan.

The report contains:

- Scan date and time
- Submitted email address
- Domain information
- DNS analysis results
- SPF and DMARC information
- Public account check results
- Scan summary
- Important limitations

---

## Project Workflow

The following diagram represents the main execution flow of the application.

```mermaid
flowchart TD
    A([Start Application]) --> B[/Enter Email Address/]
    B --> C{Email Format Valid?}

    C -- No --> D[Display Validation Error]
    D --> Z([End])

    C -- Yes --> E[Analyze Email and Domain]
    E --> F[Identify Username and Provider]

    F --> G[Perform DNS Analysis]

    G --> H[Check MX Records]
    H --> I[Check IPv4 and IPv6]
    I --> J[Check Name Servers]
    J --> K[Retrieve TXT Records]

    K --> L[Analyze SPF Policy]
    L --> M[Analyze DMARC Policy]

    M --> N[Check Gravatar]
    N --> O[Check GitHub Public Commit Metadata]

    O --> P[Collect Analysis Results]
    P --> Q[Generate Text Report]

    Q --> R[Display Scan Summary]
    R --> S([End])
```

### Workflow Explanation

| Stage | Operation | Description |
|---|---|---|
| 1 | Input | Accepts an email address from the user. |
| 2 | Validation | Checks whether the email address has valid syntax. |
| 3 | Domain Analysis | Extracts the username, domain, provider, and extension. |
| 4 | DNS Analysis | Retrieves MX, A, AAAA, NS, and TXT records. |
| 5 | SPF Analysis | Extracts information from published SPF records. |
| 6 | DMARC Analysis | Extracts information from published DMARC records. |
| 7 | Account Checks | Queries Gravatar and GitHub for public signals. |
| 8 | Report Generation | Saves the collected results into a structured text file. |
| 9 | Output | Displays the analysis results and report location. |

---

## System Architecture

The project follows a modular architecture in which each Python file is responsible for a specific operation.

### Module Responsibilities

| File | Responsibility |
|---|---|
| `main.py` | Controls the application workflow and displays results. |
| `email_validation.py` | Validates email address syntax. |
| `domain_analyzer.py` | Analyzes email domains and retrieves DNS information, including SPF and DMARC data. |
| `account_checker.py` | Checks public Gravatar and GitHub signals. |
| `rate_limit_manager.py` | Controls request frequency for external services. |
| `report_generator.py` | Generates structured text scan reports. |

### Module Interaction

```mermaid
flowchart TD
    A[main.py] --> B[email_validation.py]
    A --> C[domain_analyzer.py]
    A --> D[account_checker.py]
    A --> E[report_generator.py]

    D --> F[rate_limit_manager.py]

    C --> G[DNS Resolver]
    D --> H[Gravatar API]
    D --> I[GitHub API]

    B --> A
    C --> A
    D --> A

    E --> J[Generated TXT Report]
```

---

## Project Structure

```text
Email-OSINT-Scanner/
│
├── main.py
│
├── email_validation.py
├── domain_analyzer.py
├── account_checker.py
├── rate_limit_manager.py
├── report_generator.py
│
├── requirements.txt
├── requirements-dev.txt
├── .gitignore
│
├── tests/
│   ├── test_email_validation.py
│   ├── test_domain_analyzer.py
│   ├── test_dns_handling.py
│   ├── test_account_checker.py
│   ├── test_report_generator.py
│   └── test_rate_limit_manager.py
│
└── reports/
    └── Generated scan reports
```

**Note:** The `reports/` directory is created automatically when required. Generated report files are excluded from Git using `.gitignore`.

The virtual environment (`.venv/`), Python cache files, and pytest cache are also excluded from version control.

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Core programming language |
| dnspython | DNS record resolution |
| Requests | HTTP requests to public APIs |
| email-validator | Email syntax validation |
| hashlib | SHA-256 email hashing |
| pytest | Automated testing |
| Git | Version control |
| GitHub | Source code hosting |

---

## Installation and Setup

### Prerequisites

Make sure the following are installed:

- Python 3.12 or later
- Git
- Internet connection
- Terminal or command-line interface

### 1. Clone the Repository

```bash
git clone https://github.com/kashan-we/Email-OSINT-Scanner.git
```

Navigate into the project directory:

```bash
cd Email-OSINT-Scanner
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

### 3. Activate the Virtual Environment

**Windows (Git Bash):**

```bash
source .venv/Scripts/activate
```

**Windows (Command Prompt):**

```cmd
.venv\Scripts\activate
```

**Linux/macOS:**

```bash
source .venv/bin/activate
```

### 4. Install Dependencies

For normal application usage:

```bash
pip install -r requirements.txt
```

To install development dependencies, including pytest:

```bash
pip install -r requirements-dev.txt
```

---

## Running the Project

After installing the dependencies, execute:

```bash
python main.py
```

Enter an email address when prompted.

Example:

```text
=======================================================
                EMAIL OSINT SCANNER
          Email Intelligence & Domain Analysis
=======================================================

Enter email address: example@gmail.com
```

The scanner will begin its analysis and display the results in the terminal.

A text report will also be generated inside the `reports/` directory.

---

## Testing

The project includes an automated test suite built using `pytest`.

Tests cover:

- Email validation
- Domain analysis
- SPF and DMARC parsing
- DNS error handling
- Public account checks
- API response handling
- Rate limiting
- Report generation

### Run All Tests

```bash
python -m pytest -v
```

### Current Test Results

The current verified test suite contains:

| Test Module | Tests |
|---|---:|
| Email Validation | 10 |
| Domain Analysis | 8 |
| DNS Handling | 5 |
| Account Checker | 8 |
| Report Generator | 5 |
| Rate Limit Manager | 5 |
| **Total** | **41** |

**Latest verified result: 41 passed, 0 failed.**

The test suite uses mocked responses for external services and DNS scenarios where appropriate. Passing tests do not imply that every external service is currently reachable.

---

## Generated Scan Report

After completing the analysis, the application generates a timestamped text report.

Example directory:

```text
reports/
│
├── scan_report_2026-12-07_13-30-00.txt
├── scan_report_2026-12-07_14-15-00.txt
└── ...
```

The exact filenames depend on the scan date and time.

The report organizes the results into readable sections, making it easier to review and understand the collected information.

---

## Limitations

Email OSINT Scanner is designed for technical email and domain analysis. It does not guarantee the discovery of every online account associated with an email address.

Important limitations:

- Valid email syntax does not guarantee that a mailbox exists.
- DNS records describe domain configuration, not mailbox activity.
- A `NOT_FOUND` result does not prove that an online account does not exist.
- A Gravatar match only indicates an available public profile signal.
- GitHub commit metadata does not prove account ownership.
- SPF and DMARC parsers extract published information but are not complete RFC compliance validators.
- SPF extraction does not evaluate whether a particular sending server is authorized.
- The scanner does not currently perform data breach searches or comprehensive website registration discovery.
- Rate limiting is maintained in memory and resets when the application restarts.

---

## Responsible Usage

This project is intended for educational purposes, cybersecurity learning, and authorized OSINT research.

Users should:

- Analyze email addresses only when they have a legitimate reason.
- Respect the terms and rate limits of external services.
- Avoid using collected information for harassment, unauthorized profiling, or malicious activities.
- Handle personal information responsibly.
- Follow applicable privacy laws and regulations.

The tool only queries selected public information sources and does not access private accounts or inboxes.

---

## Future Improvements

Potential enhancements for future versions include:

- Additional public account signal integrations.
- More comprehensive email security analysis.
- Improved SPF and DMARC validation.
- JSON and HTML report formats.
- A graphical user interface.
- Better logging and diagnostic information.
- Configurable scanning options.
- Expanded automated test coverage.

These are planned improvements and are not represented as currently implemented features.

---

## Author

**Abdul Hayi**

B.Tech Computer Science and Engineering Student

GitHub: [kashan-we](https://github.com/kashan-we)

---

## Acknowledgements

- [Python](https://www.python.org/)
- [dnspython](https://www.dnspython.org/)
- [Requests](https://requests.readthedocs.io/)
- [email-validator](https://pypi.org/project/email-validator/)
- [pytest](https://docs.pytest.org/)

---

**Email OSINT Scanner — Email Intelligence & Domain Analysis Tool**