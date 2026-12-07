from rate_limit_manager import RateLimitManager


# ==================================================
# RATE LIMIT TESTS
# ==================================================

def test_requests_allowed_within_limit():

    limiter = RateLimitManager()

    for _ in range(5):

        assert limiter.allow_request(
            "GitHub",
            max_requests=5,
            window_seconds=60
        ) is True


def test_requests_blocked_after_limit():

    limiter = RateLimitManager()

    for _ in range(5):

        limiter.allow_request("GitHub", 5, 60)

    assert limiter.allow_request("GitHub", 5, 60) is False


def test_different_platforms_have_separate_limits():

    limiter = RateLimitManager()

    for _ in range(5):

        limiter.allow_request("GitHub", 5, 60)

    assert limiter.allow_request("GitHub", 5, 60) is False
    assert limiter.allow_request("Gravatar", 5, 60) is True


def test_rate_limit_resets_after_window(monkeypatch):

    limiter = RateLimitManager()

    current_time = [100]

    monkeypatch.setattr(
        "rate_limit_manager.time.monotonic",
        lambda: current_time[0]
    )

    assert limiter.allow_request("GitHub", 2, 60) is True
    assert limiter.allow_request("GitHub", 2, 60) is True
    assert limiter.allow_request("GitHub", 2, 60) is False

    current_time[0] = 161

    assert limiter.allow_request("GitHub", 2, 60) is True


def test_get_wait_time(monkeypatch):

    limiter = RateLimitManager()

    current_time = [100]

    monkeypatch.setattr(
        "rate_limit_manager.time.monotonic",
        lambda: current_time[0]
    )

    limiter.allow_request("GitHub", 1, 60)

    current_time[0] = 110

    assert limiter.get_wait_time("GitHub", 60) == 50