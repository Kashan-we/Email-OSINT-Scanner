import pytest

from email_validation import validate_email


# Valid email addresses
@pytest.mark.parametrize("email", [
    "user@gmail.com",
    "first.last@example.com",
    "user+tag@example.co.in"
])
def test_valid_emails(email):

    assert validate_email(email) is True


# Invalid email addresses
@pytest.mark.parametrize("email", [
    "a..b@example.com",
    ".user@example.com",
    "user.@example.com",
    "user@example..com",
    "user@-example.com",
    "plainaddress",
    "@example.com"
])
def test_invalid_emails(email):

    assert validate_email(email) is False