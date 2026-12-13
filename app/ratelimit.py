import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from app import config


class SlidingWindowLimiter:
    def __init__(self, max_requests: int, window_s: int):
        self.max_requests = max_requests
        self.window_s = window_s
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()  # requests run in multiple threads

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window_s:  # drop old timestamps
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_s - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0


limiter = SlidingWindowLimiter(config.RATE_LIMIT_MAX, config.RATE_LIMIT_WINDOW_S)


def rate_limit(request: Request) -> None:
    key = request.headers.get("x-api-key") or (
        request.client.host if request.client else "unknown"
    )
    ok, retry_after = limiter.check(key)
    if not ok:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )