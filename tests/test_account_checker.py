import requests

from unittest.mock import Mock, patch

from account_checker import (
    check_gravatar,
    check_github_email
)


# ==================================================
# FIXTURE: DISABLE ACTUAL RATE LIMITING
# ==================================================

def setup_rate_limit(monkeypatch):

    monkeypatch.setattr(
        "account_checker.rate_limiter.allow_request",
        lambda *args, **kwargs: True
    )

    monkeypatch.setattr(
        "account_checker.rate_limiter.get_wait_time",
        lambda *args, **kwargs: 10
    )


# ==================================================
# GRAVATAR TESTS
# ==================================================

def test_gravatar_found(monkeypatch):

    setup_rate_limit(monkeypatch)

    response = Mock()
    response.status_code = 200
    response.json.return_value = {"display_name": "Test User"}

    with patch("account_checker.requests.get", return_value=response):

        result = check_gravatar("test@example.com")

    assert result["status"] == "FOUND"


def test_gravatar_not_found(monkeypatch):

    setup_rate_limit(monkeypatch)

    response = Mock()
    response.status_code = 404

    with patch("account_checker.requests.get", return_value=response):

        result = check_gravatar("test@example.com")

    assert result["status"] == "NOT_FOUND"


def test_gravatar_invalid_json(monkeypatch):

    setup_rate_limit(monkeypatch)

    response = Mock()
    response.status_code = 200
    response.json.side_effect = ValueError

    with patch("account_checker.requests.get", return_value=response):

        result = check_gravatar("test@example.com")

    assert result["status"] == "UNKNOWN"


def test_gravatar_timeout(monkeypatch):

    setup_rate_limit(monkeypatch)

    with patch(
        "account_checker.requests.get",
        side_effect=requests.exceptions.Timeout
    ):

        result = check_gravatar("test@example.com")

    assert result["status"] == "ERROR"


# ==================================================
# GITHUB TESTS
# ==================================================

def test_github_found(monkeypatch):

    setup_rate_limit(monkeypatch)

    response = Mock()
    response.status_code = 200
    response.json.return_value = {"total_count": 3}

    with patch("account_checker.requests.get", return_value=response):

        result = check_github_email("test@example.com")

    assert result["status"] == "FOUND"


def test_github_not_found(monkeypatch):

    setup_rate_limit(monkeypatch)

    response = Mock()
    response.status_code = 200
    response.json.return_value = {"total_count": 0}

    with patch("account_checker.requests.get", return_value=response):

        result = check_github_email("test@example.com")

    assert result["status"] == "NOT_FOUND"


def test_github_invalid_response(monkeypatch):

    setup_rate_limit(monkeypatch)

    response = Mock()
    response.status_code = 200
    response.json.return_value = {"total_count": "invalid"}

    with patch("account_checker.requests.get", return_value=response):

        result = check_github_email("test@example.com")

    assert result["status"] == "UNKNOWN"


def test_github_rate_limit(monkeypatch):

    monkeypatch.setattr(
        "account_checker.rate_limiter.allow_request",
        lambda *args, **kwargs: False
    )

    monkeypatch.setattr(
        "account_checker.rate_limiter.get_wait_time",
        lambda *args, **kwargs: 10
    )

    result = check_github_email("test@example.com")

    assert result["status"] == "UNKNOWN"
    assert "rate limit" in result["message"].lower()