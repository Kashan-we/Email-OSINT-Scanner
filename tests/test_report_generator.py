import report_generator

from report_generator import (
    get_status_meaning,
    generate_scan_summary,
    generate_report
)


# ==================================================
# STATUS INTERPRETATION TESTS
# ==================================================

def test_status_meaning():

    assert "successfully found" in get_status_meaning("FOUND")

    assert "could not be determined" in get_status_meaning("UNKNOWN")

    assert "No interpretation" in get_status_meaning("INVALID_STATUS")


# ==================================================
# SCAN SUMMARY TESTS
# ==================================================

def test_scan_summary_counts():

    dns_info = {
        "mx": {"status": "FOUND"},
        "ip": {
            "ipv4_status": "FOUND",
            "ipv6_status": "FOUND"
        },
        "ns": {"status": "FOUND"},
        "txt": {"status": "NO_RECORDS"},
        "spf": {"status": "FOUND"},
        "dmarc": {"status": "FOUND"}
    }

    account_results = [
        {"platform": "GitHub", "status": "FOUND"},
        {"platform": "Gravatar", "status": "NOT_FOUND"},
        {"platform": "Other", "status": "UNKNOWN"}
    ]

    result = generate_scan_summary(
        dns_info,
        account_results
    )

    assert result["dns_checks"] == 7
    assert result["information_found"] == 6
    assert result["no_records"] == 1
    assert result["errors"] == 0

    assert result["account_checks"] == 3
    assert result["account_found"] == 1
    assert result["account_not_found"] == 1
    assert result["account_unknown"] == 1


def test_scan_summary_with_missing_data():

    result = generate_scan_summary({}, [])

    assert result["dns_checks"] == 7
    assert result["information_found"] == 0
    assert result["account_checks"] == 0
    assert result["account_found"] == 0


# ==================================================
# REPORT GENERATION TESTS
# ==================================================

def test_report_generation(tmp_path, monkeypatch):

    monkeypatch.setattr(
        report_generator,
        "__file__",
        str(tmp_path / "report_generator.py")
    )

    domain_info = {
        "username": "test",
        "domain": "example.com",
        "provider": "Example",
        "provider_type": "Custom Provider",
        "extension": ".com"
    }

    dns_info = {
        "mx": {
            "status": "FOUND",
            "mx_records": ["mail.example.com"]
        },
        "ip": {
            "ipv4_status": "FOUND",
            "ipv4": ["192.0.2.1"],
            "ipv6_status": "NO_RECORDS",
            "ipv6": []
        },
        "ns": {
            "status": "FOUND",
            "nameservers": ["ns1.example.com"]
        },
        "txt": {
            "status": "FOUND",
            "txt_records": ["v=spf1 -all"]
        },
        "spf": {
            "status": "FOUND",
            "spf_record": "v=spf1 -all"
        },
        "dmarc": {
            "status": "FOUND",
            "dmarc_record": "v=DMARC1; p=reject"
        }
    }

    account_results = [
        {
            "platform": "GitHub",
            "status": "FOUND",
            "message": "Public commits found."
        }
    ]

    report_path = generate_report(
        "test@example.com",
        domain_info,
        dns_info,
        account_results
    )

    assert report_path.exists()
    assert report_path.suffix == ".txt"

    content = report_path.read_text(encoding="utf-8")

    assert "EMAIL OSINT SCANNER" in content
    assert "test@example.com" in content
    assert "SCAN SUMMARY" in content
    assert "SPF ANALYSIS" in content
    assert "DMARC ANALYSIS" in content
    assert "ACCOUNT PRESENCE DETECTION" in content
    assert "IMPORTANT LIMITATIONS" in content
    assert "Public commits found." in content


def test_report_generation_with_incomplete_data(tmp_path, monkeypatch):

    monkeypatch.setattr(
        report_generator,
        "__file__",
        str(tmp_path / "report_generator.py")
    )

    report_path = generate_report(
        "test@example.com",
        {},
        {},
        []
    )

    assert report_path.exists()

    content = report_path.read_text(encoding="utf-8")

    assert "Report Generation: SUCCESSFUL" in content
    assert "Username: N/A" in content
    assert "IMPORTANT LIMITATIONS" in content