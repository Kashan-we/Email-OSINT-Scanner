from email_validator import validate_email as validate_email_package
from email_validator import EmailNotValidError


def validate_email(email):

    try:
        validate_email_package(
            email,
            check_deliverability=False
        )
        return True

    except EmailNotValidError:
        return False