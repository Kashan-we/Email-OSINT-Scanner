from email_validation import validate_email

from domain_analyzer import (
    analyze_domain,
    analyze_dns_records,
    analyze_dmarc_policy,
    analyze_spf_policy
)

from account_checker import (
    check_gravatar,
    check_github_email
)

from report_generator import generate_report


# ==================================================
# DISPLAY CONFIGURATION
# ==================================================

def print_header():

    print("=" * 55)
    print("                EMAIL OSINT SCANNER")
    print("          Email Intelligence & Domain Analysis")
    print("=" * 55)


def print_section(title):

    print("\n" + "-" * 55)
    print(title)
    print("-" * 55)


# ==================================================
# DNS STATUS DISPLAY
# ==================================================

def display_dns_status(status, record_name):

    messages = {
        "NO_RECORDS": f"No {record_name} records found",
        "NO_MX_RECORDS": "No MX records found",
        "NO_NS_RECORDS": "No nameserver records found",
        "NO_TXT_RECORDS": "No TXT records found",
        "DOMAIN_NOT_FOUND": "Domain does not exist",
        "TIMEOUT": f"{record_name} DNS request timed out",
        "DNS_SERVER_ERROR": "DNS server failure",
        "DNS_ERROR": "DNS lookup encountered an error"
    }

    if status == "FOUND":
        return

    if status in ["NO_RECORDS", "NO_MX_RECORDS",
                  "NO_NS_RECORDS", "NO_TXT_RECORDS",
                  "DOMAIN_NOT_FOUND"]:

        print(f"[-] {messages.get(status, status)}")

    else:

        print(f"[!] {messages.get(status, 'DNS lookup failed')}")


# ==================================================
# DOMAIN ANALYSIS
# ==================================================

def display_domain_analysis(domain_info):

    print_section("DOMAIN ANALYSIS")

    print(f"Username: {domain_info['username']}")
    print(f"Domain: {domain_info['domain']}")
    print(f"Provider: {domain_info['provider']}")
    print(f"Provider Type: {domain_info['provider_type']}")
    print(f"Extension: {domain_info['extension']}")


# ==================================================
# MX RECORD ANALYSIS
# ==================================================

def display_mx_analysis(mx_info):

    print_section("DNS ANALYSIS")

    if mx_info["status"] == "FOUND":

        print("[+] MX Records Found")

        for record in mx_info["mx_records"]:
            print(f"    Mail Server: {record}")

    else:

        display_dns_status(mx_info["status"], "MX")


# ==================================================
# IP ADDRESS ANALYSIS
# ==================================================

def display_ip_analysis(ip_info):

    print_section("IP ADDRESS ANALYSIS")

    # IPv4
    if ip_info["ipv4_status"] == "FOUND":

        print("[+] IPv4 Addresses:")

        for ip in ip_info["ipv4"]:
            print(f"    {ip}")

    else:

        display_dns_status(ip_info["ipv4_status"], "IPv4")

    # IPv6
    if ip_info["ipv6_status"] == "FOUND":

        print("\n[+] IPv6 Addresses:")

        for ip in ip_info["ipv6"]:
            print(f"    {ip}")

    else:

        display_dns_status(ip_info["ipv6_status"], "IPv6")


# ==================================================
# NAMESERVER ANALYSIS
# ==================================================

def display_ns_analysis(ns_info):

    print_section("NAMESERVER ANALYSIS")

    if ns_info["status"] == "FOUND":

        print("[+] Nameservers Found:")

        for server in ns_info["nameservers"]:
            print(f"    {server}")

    else:

        display_dns_status(ns_info["status"], "NS")


# ==================================================
# TXT RECORD ANALYSIS
# ==================================================

def display_txt_analysis(txt_info):

    print_section("TXT RECORD ANALYSIS")

    if txt_info["status"] == "FOUND":

        print("[+] TXT Records Found:")

        for record in txt_info["txt_records"]:
            print(f"    {record}")

    else:

        display_dns_status(txt_info["status"], "TXT")


# ==================================================
# SPF ANALYSIS
# ==================================================

def display_spf_analysis(spf_info):

    print_section("SPF ANALYSIS")

    if spf_info["status"] == "FOUND":

        spf_record = spf_info["spf_record"]

        print("[+] SPF Record Found:")
        print(f"    {spf_record}")

        policy = analyze_spf_policy(spf_record)

        print("\n    SPF POLICY DETAILS")

        print(f"    Version: {policy['version']}")
        print(f"    Redirect: {policy['redirect'] or 'None'}")
        print(f"    All Policy: {policy['all_policy']}")

        print(f"    Include Domains: {policy['includes'] or 'None'}")
        print(f"    IPv4 Ranges: {policy['ipv4'] or 'None'}")
        print(f"    IPv6 Ranges: {policy['ipv6'] or 'None'}")

        print("\n    Mechanism Details:")

        if policy["mechanism_details"]:

            for mechanism in policy["mechanism_details"]:

                print(
                    f"    {mechanism['mechanism']} | "
                    f"Qualifier: {mechanism['qualifier']} | "
                    f"Argument: {mechanism['argument'] or 'None'}"
                )

        else:

            print("    No mechanisms found")

        print("\n    Additional Modifiers:")

        if policy["other_modifiers"]:

            for key, value in policy["other_modifiers"].items():
                print(f"    {key}: {value}")

        else:

            print("    None")

    elif spf_info["status"] == "MULTIPLE_RECORDS":

        print("[!] Multiple SPF records detected.")
        print("[!] This may cause SPF validation failures.")

    elif spf_info["status"] == "NOT_FOUND":

        print("[-] No SPF record found")

    else:

        display_dns_status(spf_info["status"], "SPF")


# ==================================================
# DMARC ANALYSIS
# ==================================================

def display_dmarc_analysis(dmarc_info):

    print_section("DMARC ANALYSIS")

    if dmarc_info["status"] == "FOUND":

        dmarc_record = dmarc_info["dmarc_record"]

        print("[+] DMARC Record Found:")
        print(f"    {dmarc_record}")

        policy = analyze_dmarc_policy(dmarc_record)

        print("\n    DMARC POLICY DETAILS")

        print(f"    Main Policy: {policy['policy']}")
        print(f"    Subdomain Policy: {policy['subdomain_policy']}")
        print(f"    Aggregate Reporting: {policy['reporting_address']}")
        print(f"    Forensic Reporting: {policy['forensic_reporting']}")
        print(f"    Policy Percentage: {policy['percentage']}")
        print(f"    DKIM Alignment: {policy['alignment_dkim']}")
        print(f"    SPF Alignment: {policy['alignment_spf']}")
        print(f"    Failure Options: {policy['failure_options']}")
        print(f"    Report Interval: {policy['report_interval']}")

        print("\n    All DMARC Tags:")

        for key, value in policy["tags"].items():
            print(f"    {key}: {value}")

    elif dmarc_info["status"] == "NOT_FOUND":

        print("[-] No DMARC record found")

    else:

        display_dns_status(dmarc_info["status"], "DMARC")


# ==================================================
# ACCOUNT PRESENCE DETECTION
# ==================================================

def display_account_analysis(email):

    print_section("ACCOUNT PRESENCE DETECTION")

    print("[*] Checking public platform information...")

    results = []

    platforms = [
        ("Gravatar", check_gravatar),
        ("GitHub", check_github_email)
    ]

    for platform, checker in platforms:

        try:

            result = checker(email)
            results.append(result)

            print(f"\nPlatform: {result['platform']}")
            print(f"Status: {result['status']}")
            print(f"Message: {result['message']}")

        except Exception as error:

            print(f"\nPlatform: {platform}")
            print("Status: ERROR")
            print(f"Message: Platform check failed ({type(error).__name__})")

            results.append({
                "platform": platform,
                "status": "ERROR",
                "message": "Platform check could not be completed."
            })

    return results


# ==================================================
# REPORT GENERATION
# ==================================================

def create_scan_report(email, domain_info, dns_info, account_results):

    print("\n[*] Generating scan report...")

    try:

        report_path = generate_report(
            email,
            domain_info,
            dns_info,
            account_results
        )

        print("[+] Scan report generated successfully!")
        print(f"[+] Report saved at: {report_path}")

    except Exception as error:

        print("[!] Report generation failed.")
        print(f"[!] Error: {type(error).__name__}")


# ==================================================
# MAIN APPLICATION
# ==================================================

def main():

    print_header()

    email = input("\nEnter email address: ").strip().lower()

    # EMAIL VALIDATION
    if not validate_email(email):

        print("\n[-] Invalid email format")
        return

    print("\n[+] Email format validated successfully")
    print("[*] Starting email domain analysis...")

    try:

        # DOMAIN ANALYSIS
        domain_info = analyze_domain(email)

        # DNS ANALYSIS
        dns_info = analyze_dns_records(domain_info["domain"])

        print("[+] DNS analysis completed")

        # DISPLAY RESULTS
        display_domain_analysis(domain_info)

        display_mx_analysis(dns_info["mx"])

        display_ip_analysis(dns_info["ip"])

        display_ns_analysis(dns_info["ns"])

        display_txt_analysis(dns_info["txt"])

        display_spf_analysis(dns_info["spf"])

        display_dmarc_analysis(dns_info["dmarc"])

        # ACCOUNT CHECKS
        account_results = display_account_analysis(email)

        # REPORT GENERATION
        create_scan_report(
            email,
            domain_info,
            dns_info,
            account_results
        )

    except KeyboardInterrupt:

        print("\n\n[!] Scan interrupted by user.")

    except Exception as error:

        print("\n[!] An unexpected error occurred.")
        print(f"[!] Error Type: {type(error).__name__}")
        print("[!] Scan could not be completed.")


# ==================================================
# PROGRAM ENTRY POINT
# ==================================================

if __name__ == "__main__":

    main()