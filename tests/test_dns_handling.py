import dns.resolver
import dns.exception

from unittest.mock import patch

from domain_analyzer import _resolve_records


def test_dns_success():

    mock_records = ["record1", "record2"]

    with patch(
        "domain_analyzer.resolver.resolve",
        return_value=mock_records
    ):

        result = _resolve_records("example.com", "A")

    assert result["status"] == "FOUND"
    assert result["records"] == mock_records


def test_dns_domain_not_found():

    with patch(
        "domain_analyzer.resolver.resolve",
        side_effect=dns.resolver.NXDOMAIN
    ):

        result = _resolve_records("invalid.example", "A")

    assert result["status"] == "DOMAIN_NOT_FOUND"
    assert result["records"] == []


def test_dns_no_records():

    with patch(
        "domain_analyzer.resolver.resolve",
        side_effect=dns.resolver.NoAnswer
    ):

        result = _resolve_records("example.com", "MX")

    assert result["status"] == "NO_RECORDS"
    assert result["records"] == []


def test_dns_timeout():

    with patch(
        "domain_analyzer.resolver.resolve",
        side_effect=dns.exception.Timeout
    ):

        result = _resolve_records("example.com", "A")

    assert result["status"] == "TIMEOUT"
    assert result["records"] == []


def test_dns_server_error():

    with patch(
        "domain_analyzer.resolver.resolve",
        side_effect=dns.resolver.NoNameservers
    ):

        result = _resolve_records("example.com", "A")

    assert result["status"] == "DNS_SERVER_ERROR"
    assert result["records"] == []