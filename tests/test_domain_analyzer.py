import pytest

from domain_analyzer import (
    analyze_spf_policy,
    analyze_dmarc_policy
)


# ==================================================
# SPF TESTS
# ==================================================

def test_spf_basic_record():

    result = analyze_spf_policy(
        "v=spf1 include:_spf.google.com -all"
    )

    assert result["version"] == "SPF1"
    assert result["includes"] == ["_spf.google.com"]
    assert result["all_policy"] == "-all"


def test_spf_ip_addresses():

    result = analyze_spf_policy(
        "v=spf1 ip4:192.168.1.1 ip6:2001:db8::1 -all"
    )

    assert result["ipv4"] == ["192.168.1.1"]
    assert result["ipv6"] == ["2001:db8::1"]


def test_spf_qualifiers():

    result = analyze_spf_policy(
        "v=spf1 -include:example.com ~all"
    )

    assert result["mechanism_details"][0]["qualifier"] == "-"
    assert result["mechanism_details"][0]["mechanism"] == "include"
    assert result["all_policy"] == "~all"


def test_spf_redirect_modifier():

    result = analyze_spf_policy(
        "v=spf1 redirect=example.com"
    )

    assert result["redirect"] == "example.com"


def test_spf_invalid_version():

    result = analyze_spf_policy(
        "v=spf2 include:example.com -all"
    )

    assert result["version"] == "INVALID"


# ==================================================
# DMARC TESTS
# ==================================================

def test_dmarc_basic_policy():

    result = analyze_dmarc_policy(
        "v=DMARC1; p=reject; rua=mailto:reports@example.com"
    )

    assert result["policy"] == "reject"
    assert result["reporting_address"] == "mailto:reports@example.com"


def test_dmarc_all_tags():

    result = analyze_dmarc_policy(
        "v=DMARC1; p=quarantine; sp=reject; "
        "pct=75; adkim=s; aspf=r; fo=1; ri=3600"
    )

    assert result["policy"] == "quarantine"
    assert result["subdomain_policy"] == "reject"
    assert result["percentage"] == "75"
    assert result["alignment_dkim"] == "s"
    assert result["alignment_spf"] == "r"
    assert result["failure_options"] == "1"
    assert result["report_interval"] == "3600"


def test_dmarc_missing_optional_tags():

    result = analyze_dmarc_policy(
        "v=DMARC1; p=none"
    )

    assert result["policy"] == "none"
    assert result["reporting_address"] == "Not specified"
    assert result["forensic_reporting"] == "Not specified"