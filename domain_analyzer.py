import dns.resolver
import dns.exception


# ==================================================
# DNS RESOLVER CONFIGURATION
# ==================================================

resolver = dns.resolver.Resolver()
resolver.timeout = 3
resolver.lifetime = 5


# ==================================================
# DOMAIN ANALYSIS
# ==================================================

def analyze_domain(email):

    username, domain = email.rsplit("@", 1)

    domain = domain.lower()
    domain_extension = "." + domain.split(".")[-1]

    providers = {
        "gmail.com": "Google Gmail",
        "googlemail.com": "Google Gmail",
        "outlook.com": "Microsoft Outlook",
        "hotmail.com": "Microsoft Hotmail",
        "live.com": "Microsoft Live",
        "msn.com": "Microsoft MSN",
        "yahoo.com": "Yahoo Mail",
        "yahoo.co.in": "Yahoo India",
        "ymail.com": "Yahoo Mail",
        "icloud.com": "Apple iCloud",
        "me.com": "Apple Mail",
        "mac.com": "Apple Mail",
        "proton.me": "Proton Mail",
        "protonmail.com": "Proton Mail",
        "zoho.com": "Zoho Mail",
        "zohomail.com": "Zoho Mail",
        "aol.com": "AOL Mail",
        "gmx.com": "GMX Mail",
        "mail.com": "Mail.com"
    }

    provider = providers.get(
        domain,
        "Custom or Unknown Domain"
    )

    provider_type = (
        "Known Email Provider"
        if domain in providers
        else "Unrecognized Domain"
    )

    return {
        "username": username,
        "domain": domain,
        "provider": provider,
        "provider_type": provider_type,
        "extension": domain_extension
    }


# ==================================================
# CENTRALIZED DNS QUERY HANDLING
# ==================================================

def _resolve_records(domain, record_type):

    try:

        records = resolver.resolve(domain, record_type)

        return {
            "status": "FOUND",
            "records": records
        }

    except dns.resolver.NXDOMAIN:

        status = "DOMAIN_NOT_FOUND"

    except dns.resolver.NoAnswer:

        status = "NO_RECORDS"

    except dns.exception.Timeout:

        status = "TIMEOUT"

    except dns.resolver.NoNameservers:

        status = "DNS_SERVER_ERROR"

    except dns.exception.DNSException:

        status = "DNS_ERROR"

    return {
        "status": status,
        "records": []
    }


# ==================================================
# MX RECORD ANALYSIS
# ==================================================

def check_mx_records(domain):

    result = _resolve_records(domain, "MX")

    if result["status"] != "FOUND":

        status = result["status"]

        if status == "NO_RECORDS":
            status = "NO_MX_RECORDS"

        return {
            "status": status,
            "mx_records": []
        }

    mx_records = [
        str(record.exchange)
        for record in result["records"]
    ]

    return {
        "status": "FOUND",
        "mx_records": mx_records
    }


# ==================================================
# IPv4 AND IPv6 ANALYSIS
# ==================================================

def check_ip_records(domain):

    results = {
        "ipv4": [],
        "ipv6": [],
        "ipv4_status": "UNKNOWN",
        "ipv6_status": "UNKNOWN"
    }

    # IPv4
    ipv4_result = _resolve_records(domain, "A")

    results["ipv4_status"] = ipv4_result["status"]

    if ipv4_result["status"] == "FOUND":

        results["ipv4"] = [
            record.address
            for record in ipv4_result["records"]
        ]

    # IPv6
    ipv6_result = _resolve_records(domain, "AAAA")

    results["ipv6_status"] = ipv6_result["status"]

    if ipv6_result["status"] == "FOUND":

        results["ipv6"] = [
            record.address
            for record in ipv6_result["records"]
        ]

    return results


# ==================================================
# NAMESERVER ANALYSIS
# ==================================================

def check_ns_records(domain):

    result = _resolve_records(domain, "NS")

    if result["status"] != "FOUND":

        status = result["status"]

        if status == "NO_RECORDS":
            status = "NO_NS_RECORDS"

        return {
            "status": status,
            "nameservers": []
        }

    nameservers = [
        str(record.target)
        for record in result["records"]
    ]

    return {
        "status": "FOUND",
        "nameservers": nameservers
    }


# ==================================================
# TXT RECORD ANALYSIS
# ==================================================

def _extract_txt(record):

    return b"".join(record.strings).decode(
        "utf-8",
        errors="replace"
    )


def check_txt_records(domain):

    result = _resolve_records(domain, "TXT")

    if result["status"] != "FOUND":

        status = result["status"]

        if status == "NO_RECORDS":
            status = "NO_TXT_RECORDS"

        return {
            "status": status,
            "txt_records": []
        }

    txt_records = [
        _extract_txt(record)
        for record in result["records"]
    ]

    return {
        "status": "FOUND",
        "txt_records": txt_records
    }


# ==================================================
# SPF RECORD DETECTION
# ==================================================

def _find_spf_record(txt_info):

    if txt_info["status"] != "FOUND":

        status = txt_info["status"]

        if status == "NO_TXT_RECORDS":
            status = "NOT_FOUND"

        return {
            "status": status,
            "spf_record": None
        }

    spf_records = []

    for record in txt_info["txt_records"]:

        clean_record = record.strip()

        if (
            clean_record == "v=spf1"
            or clean_record.lower().startswith("v=spf1 ")
        ):

            spf_records.append(clean_record)

    if len(spf_records) == 1:

        return {
            "status": "FOUND",
            "spf_record": spf_records[0]
        }

    if len(spf_records) > 1:

        return {
            "status": "MULTIPLE_RECORDS",
            "spf_record": None
        }

    return {
        "status": "NOT_FOUND",
        "spf_record": None
    }


def check_spf_record(domain):

    txt_info = check_txt_records(domain)

    return _find_spf_record(txt_info)


# ==================================================
# DMARC RECORD DETECTION
# ==================================================

def check_dmarc_record(domain):

    dmarc_domain = f"_dmarc.{domain}"

    result = _resolve_records(dmarc_domain, "TXT")

    if result["status"] != "FOUND":

        return {
            "status": (
                "NOT_FOUND"
                if result["status"] in [
                    "NO_RECORDS",
                    "DOMAIN_NOT_FOUND"
                ]
                else result["status"]
            ),
            "dmarc_record": None
        }

    for record in result["records"]:

        txt_record = _extract_txt(record).strip()

        # DMARC version tag must be the first tag.
        if txt_record.lower().startswith("v=dmarc1;"):

            return {
                "status": "FOUND",
                "dmarc_record": txt_record
            }

    return {
        "status": "NOT_FOUND",
        "dmarc_record": None
    }


# ==================================================
# DMARC POLICY ANALYSIS
# ==================================================

def analyze_dmarc_policy(dmarc_record):

    policies = {}

    for item in dmarc_record.split(";"):

        item = item.strip()

        if "=" not in item:
            continue

        key, value = item.split("=", 1)

        key = key.strip().lower()
        value = value.strip()

        if key:
            policies[key] = value

    return {
        "policy": policies.get("p", "Not specified"),
        "subdomain_policy": policies.get("sp", "Not specified"),
        "reporting_address": policies.get("rua", "Not specified"),
        "forensic_reporting": policies.get("ruf", "Not specified"),
        "percentage": policies.get("pct", "Not specified"),
        "alignment_dkim": policies.get("adkim", "Not specified"),
        "alignment_spf": policies.get("aspf", "Not specified"),
        "failure_options": policies.get("fo", "Not specified"),
        "report_interval": policies.get("ri", "Not specified"),
        "tags": policies
    }


# ==================================================
# SPF POLICY ANALYSIS
# ==================================================

def analyze_spf_policy(spf_record):

    parts = spf_record.strip().split()

    result = {
        "version": "SPF1",
        "redirect": None,
        "includes": [],
        "ipv4": [],
        "ipv6": [],
        "all_policy": "Not specified",
        "mechanisms": [],
        "qualifiers": {},
        "mechanism_details": [],
        "other_modifiers": {}
    }

    if not parts or parts[0].lower() != "v=spf1":

        result["version"] = "INVALID"

        return result

    valid_mechanisms = [
        "all",
        "a",
        "mx",
        "ptr",
        "exists",
        "include",
        "ip4",
        "ip6"
    ]

    for item in parts[1:]:

        # Handle SPF modifiers.
        if "=" in item:

            key, value = item.split("=", 1)

            key = key.lower()

            if key == "redirect":

                result["redirect"] = value

            else:

                result["other_modifiers"][key] = value

            continue

        if not item:
            continue

        # Extract qualifier.
        qualifier = (
            item[0]
            if item[0] in "+-~?"
            else "+"
        )

        mechanism_part = (
            item[1:]
            if item[0] in "+-~?"
            else item
        )

        # Identify mechanism.
        mechanism = (
            mechanism_part
            .split(":", 1)[0]
            .split("/", 1)[0]
            .lower()
        )

        if mechanism not in valid_mechanisms:
            continue

        # Extract mechanism argument.
        argument = mechanism_part[len(mechanism):].lstrip(":")

        result["mechanisms"].append(mechanism)

        result["qualifiers"][mechanism] = qualifier

        result["mechanism_details"].append({
            "mechanism": mechanism,
            "qualifier": qualifier,
            "argument": argument or None
        })

        # Extract specific mechanism information.
        if mechanism == "all":

            result["all_policy"] = qualifier + "all"

        elif mechanism == "include":

            if argument:
                result["includes"].append(argument)

        elif mechanism == "ip4":

            if argument:
                result["ipv4"].append(argument)

        elif mechanism == "ip6":

            if argument:
                result["ipv6"].append(argument)

    return result


# ==================================================
# COMPLETE DNS ANALYSIS
# ==================================================

def analyze_dns_records(domain):

    mx_info = check_mx_records(domain)

    ip_info = check_ip_records(domain)

    ns_info = check_ns_records(domain)

    # Query TXT records only once.
    txt_info = check_txt_records(domain)

    # Reuse TXT results for SPF detection.
    spf_info = _find_spf_record(txt_info)

    # Query DMARC separately.
    dmarc_info = check_dmarc_record(domain)

    return {
        "mx": mx_info,
        "ip": ip_info,
        "ns": ns_info,
        "txt": txt_info,
        "spf": spf_info,
        "dmarc": dmarc_info
    }