import threading
import time

MAX_AGE_SECONDS = 30
MAX_FUTURE_SECONDS = 5


class ReplayError(Exception):
    pass


class ExpiredRequest(ReplayError):
    pass


class ReplayDetected(ReplayError):
    pass


class ReplayProtector:
    def __init__(self, max_age=MAX_AGE_SECONDS, max_future=MAX_FUTURE_SECONDS):
        self.max_age = max_age
        self.max_future = max_future
        self._seen = {}
        self._lock = threading.Lock()

    def check(self, session_id, request_id, timestamp, now=None):
        now = time.time() if now is None else now
        if timestamp < now - self.max_age or timestamp > now + self.max_future:
            raise ExpiredRequest("Request timestamp is outside the allowed window")
        key = (session_id, request_id)
        with self._lock:
            self._prune(now)
            if key in self._seen:
                raise ReplayDetected("Request ID already used")
            self._seen[key] = timestamp

    def _prune(self, now):
        limit = now - self.max_age
        stale = [key for key, ts in self._seen.items() if ts < limit]
        for key in stale:
            del self._seen[key]