from datetime import datetime
from pathlib import Path
import re

from domain_analyzer import (
    analyze_spf_policy,
    analyze_dmarc_policy
)


# ==================================================
# STATUS INTERPRETATION
# ==================================================

def get_status_meaning(status):

    meanings = {
        "FOUND": "Information was successfully found.",
        "NOT_FOUND": "No matching record or public information was found.",
        "UNKNOWN": "The result could not be determined.",
        "ERROR": "An error occurred during the check.",
        "TIMEOUT": "The lookup exceeded its allowed time.",
        "DOMAIN_NOT_FOUND": "The domain could not be found.",
        "NO_MX_RECORDS": "No MX records were found.",
        "NO_NS_RECORDS": "No nameserver records were found.",
        "NO_TXT_RECORDS": "No TXT records were found.",
        "NO_RECORDS": "No records of this type were found.",
        "DNS_SERVER_ERROR": "The DNS server could not complete the request.",
        "DNS_ERROR": "A DNS-related error occurred.",
        "MULTIPLE_RECORDS": "Multiple SPF records were detected.",
    }

    return meanings.get(
        status,
        "No interpretation available for this status."
    )


# ==================================================
# REPORT FORMATTING HELPERS
# ==================================================

def add_section(report, title):

    report.append("\n" + "-" * 65)
    report.append(title)
    report.append("-" * 65)


def add_status(report, status):

    report.append(f"Status: {status}")
    report.append(
        f"Interpretation: {get_status_meaning(status)}"
    )


def add_list(report, title, items):

    report.append(f"{title}:")

    if items:

        for item in items:
            report.append(f"    {item}")

    else:

        report.append("    None available")


def safe_dict(value):

    return value if isinstance(value, dict) else {}


# ==================================================
# SCAN SUMMARY
# ==================================================

def generate_scan_summary(dns_info, account_results):

    dns_info = safe_dict(dns_info)

    ip_info = safe_dict(dns_info.get("ip"))

    dns_statuses = [
        safe_dict(dns_info.get("mx")).get("status", "UNKNOWN"),
        ip_info.get("ipv4_status", "UNKNOWN"),
        ip_info.get("ipv6_status", "UNKNOWN"),
        safe_dict(dns_info.get("ns")).get("status", "UNKNOWN"),
        safe_dict(dns_info.get("txt")).get("status", "UNKNOWN"),
        safe_dict(dns_info.get("spf")).get("status", "UNKNOWN"),
        safe_dict(dns_info.get("dmarc")).get("status", "UNKNOWN")
    ]

    found_count = dns_statuses.count("FOUND")

    no_record_statuses = [
        "NOT_FOUND",
        "NO_MX_RECORDS",
        "NO_NS_RECORDS",
        "NO_TXT_RECORDS",
        "NO_RECORDS"
    ]

    no_record_count = sum(
        status in no_record_statuses
        for status in dns_statuses
    )

    error_statuses = [
        "TIMEOUT",
        "DNS_SERVER_ERROR",
        "DNS_ERROR",
        "DOMAIN_NOT_FOUND",
        "UNKNOWN",
        "ERROR",
        "MULTIPLE_RECORDS"
    ]

    error_count = sum(
        status in error_statuses
        for status in dns_statuses
    )

    account_found = sum(
        safe_dict(result).get("status") == "FOUND"
        for result in account_results
    )

    account_not_found = sum(
        safe_dict(result).get("status") == "NOT_FOUND"
        for result in account_results
    )

    account_unknown = sum(
        safe_dict(result).get("status") not in [
            "FOUND",
            "NOT_FOUND"
        ]
        for result in account_results
    )

    return {
        "dns_checks": len(dns_statuses),
        "information_found": found_count,
        "no_records": no_record_count,
        "errors": error_count,
        "account_checks": len(account_results),
        "account_found": account_found,
        "account_not_found": account_not_found,
        "account_unknown": account_unknown
    }


# ==================================================
# DOMAIN ANALYSIS
# ==================================================

def add_domain_analysis(report, domain_info):

    add_section(report, "DOMAIN ANALYSIS")

    for key, label in [
        ("username", "Username"),
        ("domain", "Domain"),
        ("provider", "Provider"),
        ("provider_type", "Provider Type"),
        ("extension", "Extension")
    ]:

        report.append(
            f"{label}: {domain_info.get(key, 'N/A')}"
        )


# ==================================================
# MX RECORD ANALYSIS
# ==================================================

def add_mx_analysis(report, dns_info):

    add_section(report, "MX RECORD ANALYSIS")

    mx_info = safe_dict(dns_info.get("mx"))

    status = mx_info.get("status", "UNKNOWN")

    add_status(report, status)

    add_list(
        report,
        "Mail Servers",
        mx_info.get("mx_records", [])
    )


# ==================================================
# IP ADDRESS ANALYSIS
# ==================================================

def add_ip_analysis(report, dns_info):

    add_section(report, "IP ADDRESS ANALYSIS")

    ip_info = safe_dict(dns_info.get("ip"))

    for version in ["ipv4", "ipv6"]:

        status = ip_info.get(
            f"{version}_status",
            "UNKNOWN"
        )

        addresses = ip_info.get(version, [])

        report.append(f"\n{version.upper()} ANALYSIS")

        add_status(report, status)

        add_list(
            report,
            f"{version.upper()} Addresses",
            addresses
        )


# ==================================================
# NAMESERVER ANALYSIS
# ==================================================

def add_ns_analysis(report, dns_info):

    add_section(report, "NAMESERVER ANALYSIS")

    ns_info = safe_dict(dns_info.get("ns"))

    status = ns_info.get("status", "UNKNOWN")

    add_status(report, status)

    add_list(
        report,
        "Nameservers",
        ns_info.get("nameservers", [])
    )


# ==================================================
# TXT RECORD ANALYSIS
# ==================================================

def add_txt_analysis(report, dns_info):

    add_section(report, "TXT RECORD ANALYSIS")

    txt_info = safe_dict(dns_info.get("txt"))

    status = txt_info.get("status", "UNKNOWN")

    add_status(report, status)

    add_list(
        report,
        "TXT Records",
        txt_info.get("txt_records", [])
    )


# ==================================================
# SPF ANALYSIS
# ==================================================

def add_spf_analysis(report, dns_info):

    add_section(report, "SPF ANALYSIS")

    spf_info = safe_dict(dns_info.get("spf"))

    status = spf_info.get("status", "UNKNOWN")

    add_status(report, status)

    if status == "MULTIPLE_RECORDS":

        report.append(
            "Warning: Multiple SPF records were detected. "
            "This can cause SPF validation failures."
        )

        return

    if status != "FOUND":

        return

    spf_record = spf_info.get("spf_record")

    if not spf_record:

        report.append("SPF record data is unavailable.")

        return

    report.append(f"\nSPF Record: {spf_record}")

    try:

        policy = analyze_spf_policy(spf_record)

        report.append("\nSPF POLICY DETAILS")

        report.append(f"Version: {policy['version']}")
        report.append(f"Redirect: {policy['redirect'] or 'None'}")
        report.append(f"All Policy: {policy['all_policy']}")

        add_list(
            report,
            "Include Domains",
            policy["includes"]
        )

        add_list(
            report,
            "IPv4 Ranges",
            policy["ipv4"]
        )

        add_list(
            report,
            "IPv6 Ranges",
            policy["ipv6"]
        )

        report.append("\nSPF MECHANISM DETAILS")

        for mechanism in policy["mechanism_details"]:

            report.append(
                f"Mechanism: {mechanism['mechanism']} | "
                f"Qualifier: {mechanism['qualifier']} | "
                f"Argument: {mechanism['argument'] or 'None'}"
            )

        if not policy["mechanism_details"]:

            report.append("No mechanisms found.")

        report.append("\nADDITIONAL SPF MODIFIERS")

        if policy["other_modifiers"]:

            for key, value in policy["other_modifiers"].items():

                report.append(f"{key}: {value}")

        else:

            report.append("None")

    except (ValueError, KeyError, TypeError, IndexError):

        report.append(
            "SPF policy parsing could not be completed."
        )


# ==================================================
# DMARC ANALYSIS
# ==================================================

def add_dmarc_analysis(report, dns_info):

    add_section(report, "DMARC ANALYSIS")

    dmarc_info = safe_dict(dns_info.get("dmarc"))

    status = dmarc_info.get("status", "UNKNOWN")

    add_status(report, status)

    if status != "FOUND":

        return

    dmarc_record = dmarc_info.get("dmarc_record")

    if not dmarc_record:

        report.append("DMARC record data is unavailable.")

        return

    report.append(f"\nDMARC Record: {dmarc_record}")

    try:

        policy = analyze_dmarc_policy(dmarc_record)

        report.append("\nDMARC POLICY DETAILS")

        report.append(f"Main Policy: {policy['policy']}")
        report.append(
            f"Subdomain Policy: {policy['subdomain_policy']}"
        )
        report.append(
            f"Aggregate Reporting: {policy['reporting_address']}"
        )
        report.append(
            f"Forensic Reporting: {policy['forensic_reporting']}"
        )
        report.append(
            f"Policy Percentage: {policy['percentage']}"
        )
        report.append(
            f"DKIM Alignment: {policy['alignment_dkim']}"
        )
        report.append(
            f"SPF Alignment: {policy['alignment_spf']}"
        )
        report.append(
            f"Failure Options: {policy['failure_options']}"
        )
        report.append(
            f"Report Interval: {policy['report_interval']}"
        )

        report.append("\nALL DMARC TAGS")

        for key, value in policy["tags"].items():

            report.append(f"{key}: {value}")

    except (ValueError, KeyError, TypeError):

        report.append(
            "DMARC policy parsing could not be completed."
        )


# ==================================================
# ACCOUNT PRESENCE DETECTION
# ==================================================

def add_account_analysis(report, account_results):

    add_section(report, "ACCOUNT PRESENCE DETECTION")

    for result in account_results:

        result = safe_dict(result)

        platform = result.get(
            "platform",
            "Unknown Platform"
        )

        status = result.get("status", "UNKNOWN")

        message = result.get(
            "message",
            "No additional information."
        )

        report.append(f"\nPlatform: {platform}")
        report.append(f"Status: {status}")
        report.append(f"Message: {message}")

        report.append(
            f"Interpretation: {get_status_meaning(status)}"
        )


# ==================================================
# IMPORTANT LIMITATIONS
# ==================================================

def add_limitations(report):

    add_section(report, "IMPORTANT LIMITATIONS")

    limitations = [
        "Valid email syntax does not confirm mailbox existence.",
        "A NOT_FOUND result does not prove an online account does not exist.",
        "Public signals do not establish email ownership.",
        "DNS results describe domain configuration, not mailbox activity.",
        "SPF and DMARC extraction does not constitute complete standards validation.",
        "SPF policy extraction does not perform actual SPF authorization evaluation."
    ]

    for index, limitation in enumerate(limitations, start=1):

        report.append(f"{index}. {limitation}")


# ==================================================
# MAIN REPORT GENERATOR
# ==================================================

def generate_report(email, domain_info, dns_info, account_results):

    report = []

    domain_info = safe_dict(domain_info)
    dns_info = safe_dict(dns_info)

    account_results = (
        account_results
        if isinstance(account_results, list)
        else []
    )

    # REPORT HEADER
    report.append("=" * 65)
    report.append("                  EMAIL OSINT SCANNER")
    report.append("                       SCAN REPORT")
    report.append("=" * 65)

    report.append(
        f"\nScan Date: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}"
    )

    report.append(f"Email Address: {email}")

    # SCAN SUMMARY
    summary = generate_scan_summary(
        dns_info,
        account_results
    )

    add_section(report, "SCAN SUMMARY")

    report.append("Report Generation: SUCCESSFUL")

    report.append(
        f"DNS Checks: {summary['dns_checks']}"
    )

    report.append(
        f"Information Found: {summary['information_found']}"
    )

    report.append(
        f"No Records Found: {summary['no_records']}"
    )

    report.append(
        f"Errors or Inconclusive Results: {summary['errors']}"
    )

    report.append(
        f"Account Platforms Checked: {summary['account_checks']}"
    )

    report.append(
        f"Public Signals Found: {summary['account_found']}"
    )

    report.append(
        f"No Matching Public Signals: {summary['account_not_found']}"
    )

    report.append(
        f"Inconclusive Account Checks: {summary['account_unknown']}"
    )

    # REPORT SECTIONS
    add_domain_analysis(report, domain_info)

    add_mx_analysis(report, dns_info)

    add_ip_analysis(report, dns_info)

    add_ns_analysis(report, dns_info)

    add_txt_analysis(report, dns_info)

    add_spf_analysis(report, dns_info)

    add_dmarc_analysis(report, dns_info)

    add_account_analysis(report, account_results)

    add_limitations(report)

    # REPORT FOOTER
    report.append("\n" + "=" * 65)
    report.append("                    END OF REPORT")
    report.append("=" * 65)

    # CREATE REPORT DIRECTORY
    reports_folder = (
        Path(__file__).resolve().parent / "reports"
    )

    reports_folder.mkdir(
        parents=True,
        exist_ok=True
    )

    # GENERATE UNIQUE FILENAME
    safe_email = re.sub(
        r"[^a-zA-Z0-9]+",
        "_",
        email
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = (
        f"email_scan_{safe_email}_{timestamp}.txt"
    )

    report_path = reports_folder / filename

    # SAVE REPORT
    report_path.write_text(
        "\n".join(report),
        encoding="utf-8"
    )

    return report_path