import time
from collections import defaultdict, deque


class RateLimitManager:

    def __init__(self):
        self.request_history = defaultdict(deque)

    def allow_request(self, platform, max_requests=5, window_seconds=60):

        current_time = time.monotonic()

        history = self.request_history[platform]

        # Remove expired request timestamps
        while history and current_time - history[0] >= window_seconds:
            history.popleft()

        # Check whether the request limit has been reached
        if len(history) >= max_requests:
            return False

        # Record the new request
        history.append(current_time)

        return True

    def get_wait_time(self, platform, window_seconds=60):

        history = self.request_history[platform]

        if not history:
            return 0

        current_time = time.monotonic()

        wait_time = window_seconds - (current_time - history[0])

        return max(0, round(wait_time, 2))