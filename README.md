<div align="center">

# Email OSINT Scanner

**Email intelligence and domain analysis from public data sources, in one command.**

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-52%20passing-2EA44F?logo=pytest&logoColor=white)
![Interface](https://img.shields.io/badge/interface-CLI-lightgrey)
![Data Sources](https://img.shields.io/badge/data-public%20sources%20only-blue)

</div>

---

## Overview

Email OSINT Scanner takes a single email address and produces a structured report built only from publicly available information. It validates the address, inspects the domain's DNS and email-authentication configuration (SPF and DMARC), and looks for public account signals on selected platforms.

The tool is deliberately conservative about what it claims. DNS checks report precise outcomes (for example `FOUND`, `NO_RECORDS`, `DOMAIN_NOT_FOUND`, `TIMEOUT`, `DNS_SERVER_ERROR`, `MULTIPLE_RECORDS`), and every platform check returns one of four explicit statuses, so a result you can verify is never confused with one you cannot:

| Status | Meaning |
|---|---|
| `FOUND` | A public signal or record was found. |
| `NOT_FOUND` | Nothing matched. This does not prove an account does not exist. |
| `UNKNOWN` | The check was inconclusive (rate limit, access denied, unexpected response). |
| `ERROR` | The request failed (timeout, connection problem). |

## Features

- **Syntax validation** using `email-validator`, kept separate from DNS lookups.
- **Domain profiling**: username, domain, known provider (Gmail, Outlook, Yahoo, iCloud, Proton, Zoho and others), and TLD.
- **DNS analysis** with `dnspython`: MX, A, AAAA, NS and TXT records, with distinct handling for missing records, non-existent domains, timeouts and server failures.
- **SPF parsing**: version, mechanisms, qualifiers, `include` domains, IPv4/IPv6 ranges, `redirect`, other modifiers, and the final `all` policy. Multiple SPF records are detected and flagged.
- **DMARC parsing**: `p`, `sp`, `rua`, `ruf`, `pct`, `adkim`, `aspf`, `fo`, report interval, and all remaining tags.
- **Public account signals**: Gravatar (SHA-256 email hash lookup), GitHub (public commit search by author email) and GitLab (exact public-email match).
- **Concurrent scanning**: DNS lookups and platform checks run in parallel, so a scan takes about as long as its slowest request.
- **Per-platform rate limiting**: thread-safe sliding window, 5 requests per 60 seconds per platform, using a monotonic clock.
- **Scriptable CLI**: pass the address as an argument, choose the output directory, skip account checks, and use meaningful exit codes.
- **JSON export** alongside the text report for automation and further processing.
- **Timestamped text reports** with a scan summary, plain-language status interpretations, and a limitations section.

## Architecture

The project is a flat set of single-responsibility modules. `main.py` orchestrates the flow and owns all terminal output; every other module is independent of the CLI and can be imported on its own.

```mermaid
flowchart LR
    CLI["main.py<br/>CLI orchestration"]

    CLI --> V["email_validation.py<br/>Syntax validation"]
    CLI --> D["domain_analyzer.py<br/>Domain, DNS, SPF, DMARC"]
    CLI --> A["account_checker.py<br/>Platform registry and checkers"]
    CLI --> R["report_generator.py<br/>Text report builder"]

    A --> L["rate_limit_manager.py<br/>Sliding-window limiter"]

    D -.-> DNS[("DNS resolvers")]
    A -.-> GR[("Gravatar API")]
    A -.-> GH[("GitHub API")]
    A -.-> GL[("GitLab API")]
    R --> D
    R -.-> OUT[["reports/*.txt, *.json"]]
```

### Execution flow

```mermaid
flowchart TD
    S([Start]) --> IN[/Enter email address/]
    IN --> VAL{Valid syntax?}
    VAL -- No --> ERR[Show error] --> E([End])
    VAL -- Yes --> DOM[Extract username, domain, provider]
    DOM --> DNS[Resolve MX, A, AAAA, NS, TXT in parallel]
    DNS --> POL[Parse SPF and DMARC policies]
    POL --> ACC[Run registered account checks in parallel]
    ACC --> REP[Generate timestamped report]
    REP --> E
```

### Modules

| Module | Responsibility |
|---|---|
| `main.py` | Entry point. Reads input, runs each stage, prints results, triggers report generation. |
| `email_validation.py` | Syntax-only validation (`check_deliverability=False`). |
| `domain_analyzer.py` | Domain profiling, centralized DNS resolution, SPF and DMARC extraction and parsing. |
| `account_checker.py` | Standardized result format, HTTP error mapping, platform checkers, and the `PLATFORM_REGISTRY` consumed by `discover_accounts()`. |
| `rate_limit_manager.py` | `RateLimitManager`: in-memory sliding-window limiter keyed by platform. |
| `report_generator.py` | Builds the report sections and writes the file to `reports/`. |

### Extending the scanner

Account checks are registry-driven. To add a platform, write a function that returns the standard result dictionary (`platform`, `status`, `message`) and add an entry to `PLATFORM_REGISTRY` in `account_checker.py`:

```python
PLATFORM_REGISTRY = [
    {"platform": "Gravatar", "category": "Social Media", "checker": check_gravatar},
    {"platform": "GitHub",   "category": "Development",  "checker": check_github_email},
    {"platform": "GitLab",   "category": "Development",  "checker": check_gitlab_email},
]
```

No changes to `main.py` or `report_generator.py` are needed.

## Project Structure

```text
Email-OSINT-Scanner/
├── main.py                  # CLI entry point
├── email_validation.py      # Email syntax validation
├── domain_analyzer.py       # Domain, DNS, SPF and DMARC analysis
├── account_checker.py       # Public account signal checks
├── rate_limit_manager.py    # Per-platform rate limiting
├── report_generator.py      # Report generation
├── tests/
│   ├── test_email_validation.py
│   ├── test_domain_analyzer.py
│   ├── test_dns_handling.py
│   ├── test_account_checker.py
│   ├── test_rate_limit_manager.py
│   ├── test_report_generator.py
│   └── test_new_features.py
├── reports/                 # Generated reports (git-ignored, created on demand)
├── requirements.txt
├── requirements-dev.txt
└── .gitignore
```

## Getting Started

### Prerequisites

- Python 3.12 or later
- Git
- An internet connection

### Installation

```bash
git clone https://github.com/Kashan-we/Email-OSINT-Scanner.git
cd Email-OSINT-Scanner

python -m venv .venv
```

Activate the virtual environment:

| Platform | Command |
|---|---|
| Linux / macOS | `source .venv/bin/activate` |
| Windows (PowerShell / CMD) | `.venv\Scripts\activate` |
| Windows (Git Bash) | `source .venv/Scripts/activate` |

Install dependencies:

```bash
pip install -r requirements.txt        # runtime
pip install -r requirements-dev.txt    # runtime + pytest
```

### Usage

```bash
python main.py                          # prompts for an address
python main.py user@example.com         # scan directly
python main.py user@example.com --json  # also write a JSON report
```

| Option | Description |
|---|---|
| `email` | Address to scan. Prompted for if omitted. |
| `--json` | Also save a machine-readable `.json` report next to the text report. |
| `--output-dir PATH` | Write reports to `PATH` instead of `./reports`. |
| `--skip-accounts` | DNS analysis only; skip Gravatar, GitHub and GitLab. |

**Exit codes:** `0` success, `1` scan or report failure, `2` invalid email format, `130` interrupted.

**Optional:** set `GITHUB_TOKEN` to authenticate GitHub requests and raise its search rate limit. No token is required.

```bash
export GITHUB_TOKEN=<your_token>        # PowerShell: $env:GITHUB_TOKEN="<your_token>"
```

### Reports

Each scan writes a uniquely named file:

```text
reports/email_scan_<sanitized_email>_<YYYYMMDD_HHMMSS_microseconds>.txt
```

A report contains the scan summary, domain analysis, MX / IP / NS / TXT results, parsed SPF and DMARC policies, account check results, and a list of limitations. Reports can contain personal data, so they are excluded from version control by default.

## Testing

```bash
python -m pytest -v
```

| Test module | Tests | Covers |
|---|---:|---|
| `test_email_validation.py` | 10 | Valid and invalid address formats |
| `test_domain_analyzer.py` | 8 | SPF parsing (basic, IP ranges, qualifiers, redirect, invalid version) and DMARC parsing (basic, all tags, missing tags) |
| `test_dns_handling.py` | 5 | Success, non-existent domain, no records, timeout, DNS server failure |
| `test_account_checker.py` | 8 | Gravatar and GitHub: found, not found, invalid responses, timeout, rate limit |
| `test_rate_limit_manager.py` | 5 | Limit enforcement, per-platform isolation, window reset, wait time |
| `test_report_generator.py` | 5 | Status wording, summary counts, full and incomplete-data reports |
| `test_new_features.py` | 11 | GitLab, GitHub token, parallel discovery, thread-safe limiter, JSON export, CLI |
| **Total** | **52** | |

External services and DNS failures are mocked, so the suite runs offline and passing tests do not imply the live services are reachable.

## Technology Stack

| Component | Technology |
|---|---|
| Language | Python 3.12 |
| DNS resolution | [dnspython](https://www.dnspython.org/) 2.9.2 |
| HTTP client | [Requests](https://requests.readthedocs.io/) 2.34.2 |
| Email validation | [email-validator](https://pypi.org/project/email-validator/) 2.4.0 |
| Testing | [pytest](https://docs.pytest.org/) 9.2.0 |

## Limitations

- Valid syntax does not prove a mailbox exists; deliverability is intentionally not checked.
- DNS records describe domain configuration, not mailbox activity.
- `NOT_FOUND` does not prove an account does not exist.
- A Gravatar or GitHub match is a public signal, not proof of identity or ownership.
- SPF and DMARC parsers extract published data. They are not RFC compliance validators, and SPF authorization is not evaluated.
- Data breach lookups and broad website registration discovery are not performed.
- Rate limiting is in memory and resets when the program restarts.
- GitHub's unauthenticated search API has its own limits and may return `UNKNOWN` under load.

## Responsible Use

This project is intended for education, cybersecurity learning and authorized OSINT research. Only analyze addresses you have a legitimate reason to investigate, respect the terms and rate limits of the services queried, handle results as personal data, and follow applicable privacy laws. The tool queries public sources only and never accesses private accounts or inboxes.

## Roadmap

- More platform checkers
- HTML report format
- Structured logging
- Optional GUI
- Broader test coverage

## Author

**Abdul Hayi**
B.Tech Computer Science and Engineering

[![GitHub](https://img.shields.io/badge/GitHub-Kashan--we-181717?logo=github&logoColor=white)](https://github.com/Kashan-we)

---

<div align="center">

Built with Python for learning and authorized research.

</div>