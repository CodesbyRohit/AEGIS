"""Lightweight in-process sliding-window rate limiter for scan submissions."""

from __future__ import annotations

import asyncio
import math
import time
from collections import deque


class SlidingWindowRateLimiter:
    """Thread/async-safe per-key sliding-window rate limiter."""

    def __init__(self, *, max_requests: int, window_seconds: int) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    async def check_and_record(self, key: str) -> tuple[bool, int]:
        """Return `(allowed, retry_after_seconds)` for the given client key."""
        now = time.monotonic()
        cutoff = now - self._window_seconds

        async with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(1, math.ceil((bucket[0] + self._window_seconds) - now))
                return False, retry_after

            bucket.append(now)

            # Prune empty stale keys lazily when map grows
            if len(self._buckets) > 1024:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    self._buckets.pop(k, None)

            return True, 0
