import requests
import hashlib

from rate_limit_manager import RateLimitManager


# ==================================================
# CONFIGURATION
# ==================================================

VALID_STATUSES = [
    "FOUND",
    "NOT_FOUND",
    "UNKNOWN",
    "ERROR"
]

REQUEST_TIMEOUT = 10

rate_limiter = RateLimitManager()


# ==================================================
# STANDARDIZED RESULT
# ==================================================

def create_result(platform, status, message):

    if status not in VALID_STATUSES:

        status = "UNKNOWN"
        message = "Unrecognized detection status."

    return {
        "platform": platform,
        "status": status,
        "message": message
    }


# ==================================================
# HTTP STATUS HANDLING
# ==================================================

def handle_http_error(platform, status_code):

    if status_code == 429:

        return create_result(
            platform,
            "UNKNOWN",
            "Platform API rate limit reached."
        )

    if status_code == 403:

        return create_result(
            platform,
            "UNKNOWN",
            "Access denied or API rate limit reached."
        )

    if status_code == 401:

        return create_result(
            platform,
            "UNKNOWN",
            "API authentication is required."
        )

    if status_code >= 500:

        return create_result(
            platform,
            "UNKNOWN",
            "Platform server is temporarily unavailable."
        )

    return create_result(
        platform,
        "UNKNOWN",
        f"Unexpected HTTP status: {status_code}"
    )


# ==================================================
# GRAVATAR ACCOUNT CHECK
# ==================================================

def check_gravatar(email):

    email = email.strip().lower()

    # LOCAL RATE LIMIT
    if not rate_limiter.allow_request(
        "Gravatar",
        max_requests=5,
        window_seconds=60
    ):

        wait_time = rate_limiter.get_wait_time(
            "Gravatar",
            60
        )

        return create_result(
            "Gravatar",
            "UNKNOWN",
            f"Local rate limit reached. Try again in {wait_time} seconds."
        )

    # GENERATE EMAIL HASH
    email_hash = hashlib.sha256(
        email.encode("utf-8")
    ).hexdigest()

    url = (
        f"https://api.gravatar.com/v3/profiles/{email_hash}"
    )

    try:

        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT
        )

        # PROFILE FOUND
        if response.status_code == 200:

            try:

                data = response.json()

            except ValueError:

                return create_result(
                    "Gravatar",
                    "UNKNOWN",
                    "Gravatar returned an invalid JSON response."
                )

            if not isinstance(data, dict):

                return create_result(
                    "Gravatar",
                    "UNKNOWN",
                    "Unexpected Gravatar response structure."
                )

            return create_result(
                "Gravatar",
                "FOUND",
                "A public Gravatar profile was found."
            )

        # PROFILE NOT FOUND
        if response.status_code == 404:

            return create_result(
                "Gravatar",
                "NOT_FOUND",
                "No public Gravatar profile was found."
            )

        # OTHER HTTP RESPONSES
        return handle_http_error(
            "Gravatar",
            response.status_code
        )

    except requests.exceptions.Timeout:

        return create_result(
            "Gravatar",
            "ERROR",
            "Gravatar request timed out."
        )

    except requests.exceptions.ConnectionError:

        return create_result(
            "Gravatar",
            "ERROR",
            "Could not connect to the Gravatar API."
        )

    except requests.exceptions.RequestException:

        return create_result(
            "Gravatar",
            "ERROR",
            "An HTTP request error occurred."
        )


# ==================================================
# GITHUB PUBLIC COMMIT CHECK
# ==================================================

def check_github_email(email):

    email = email.strip().lower()

    # LOCAL RATE LIMIT
    if not rate_limiter.allow_request(
        "GitHub",
        max_requests=5,
        window_seconds=60
    ):

        wait_time = rate_limiter.get_wait_time(
            "GitHub",
            60
        )

        return create_result(
            "GitHub",
            "UNKNOWN",
            f"Local rate limit reached. Try again in {wait_time} seconds."
        )

    url = "https://api.github.com/search/commits"

    params = {
        "q": f"author-email:{email}",
        "per_page": 1
    }

    headers = {
        "Accept": "application/vnd.github+json"
    }

    try:

        response = requests.get(
            url,
            params=params,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        # SUCCESSFUL RESPONSE
        if response.status_code == 200:

            try:

                data = response.json()

            except ValueError:

                return create_result(
                    "GitHub",
                    "UNKNOWN",
                    "GitHub returned an invalid JSON response."
                )

            # VALIDATE RESPONSE STRUCTURE
            if not isinstance(data, dict):

                return create_result(
                    "GitHub",
                    "UNKNOWN",
                    "Unexpected GitHub response structure."
                )

            total_count = data.get("total_count")

            if (
                isinstance(total_count, bool)
                or not isinstance(total_count, int)
                or total_count < 0
            ):

                return create_result(
                    "GitHub",
                    "UNKNOWN",
                    "GitHub response contains an invalid result count."
                )

            # MATCHING COMMITS FOUND
            if total_count > 0:

                return create_result(
                    "GitHub",
                    "FOUND",
                    "Public commits matching this email were found."
                )

            # NO MATCHING COMMITS
            return create_result(
                "GitHub",
                "NOT_FOUND",
                "No public commits matching this email were found."
            )

        # OTHER HTTP RESPONSES
        return handle_http_error(
            "GitHub",
            response.status_code
        )

    except requests.exceptions.Timeout:

        return create_result(
            "GitHub",
            "ERROR",
            "GitHub request timed out."
        )

    except requests.exceptions.ConnectionError:

        return create_result(
            "GitHub",
            "ERROR",
            "Could not connect to the GitHub API."
        )

    except requests.exceptions.RequestException:

        return create_result(
            "GitHub",
            "ERROR",
            "An HTTP request error occurred."
        )
# ==================================================
# GITLAB PUBLIC EMAIL CHECK
# ==================================================

def check_gitlab_email(email):

    email = email.strip().lower()

    if not rate_limiter.allow_request(
        "GitLab",
        max_requests=5,
        window_seconds=60
    ):

        wait_time = rate_limiter.get_wait_time(
            "GitLab",
            60
        )

        return create_result(
            "GitLab",
            "UNKNOWN",
            f"Local rate limit reached. Try again in {wait_time} seconds."
        )

    url = "https://gitlab.com/api/v4/users"

    params = {
        "search": email,
        "per_page": 100
    }

    try:

        response = requests.get(
            url,
            params=params,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 200:

            try:
                data = response.json()

            except ValueError:

                return create_result(
                    "GitLab",
                    "UNKNOWN",
                    "GitLab returned invalid JSON."
                )

            if not isinstance(data, list):

                return create_result(
                    "GitLab",
                    "UNKNOWN",
                    "Unexpected GitLab response structure."
                )

            for user in data:

                if not isinstance(user, dict):
                    continue

                public_email = user.get("public_email")

                if (
                    isinstance(public_email, str)
                    and public_email.strip().lower() == email
                ):

                    return create_result(
                        "GitLab",
                        "FOUND",
                        "An exact public email match was found."
                    )

            return create_result(
                "GitLab",
                "NOT_FOUND",
                "No exact public email match was found."
            )

        return handle_http_error(
            "GitLab",
            response.status_code
        )

    except requests.exceptions.Timeout:

        return create_result(
            "GitLab",
            "ERROR",
            "GitLab request timed out."
        )

    except requests.exceptions.ConnectionError:

        return create_result(
            "GitLab",
            "ERROR",
            "Could not connect to GitLab API."
        )

    except requests.exceptions.RequestException:

        return create_result(
            "GitLab",
            "ERROR",
            "An HTTP request error occurred."
        )
# ==================================================
# PLATFORM REGISTRY
# ==================================================

PLATFORM_REGISTRY = [
    {
        "platform": "Gravatar",
        "category": "Social Media",
        "checker": check_gravatar
    },
    {
        "platform": "GitHub",
        "category": "Development",
        "checker": check_github_email
    }
]


# ==================================================
# CENTRAL ACCOUNT DISCOVERY ENGINE
# ==================================================

def discover_accounts(email):

    results = []

    for platform_info in PLATFORM_REGISTRY:

        platform = platform_info["platform"]
        category = platform_info["category"]
        checker = platform_info["checker"]

        try:

            result = checker(email)

            result["category"] = category

            results.append(result)

        except Exception:

            results.append({
                "platform": platform,
                "category": category,
                "status": "ERROR",
                "message": "Platform check could not be completed."
            })

    return results