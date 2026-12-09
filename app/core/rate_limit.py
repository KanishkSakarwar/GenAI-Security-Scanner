"""Process-local request rate and concurrency limiter."""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict, deque


class RateLimitExceeded(RuntimeError):
    """Raised when scan admission limits are exceeded."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class ScanLimiter:
    """Limit rolling per-IP scan starts and active scan slots."""

    def __init__(
        self,
        scans_per_hour: int = 3,
        max_concurrent_scans: int = 3,
        max_concurrent: int | None = None,
        max_ip_entries: int = 4096,
    ) -> None:
        self.scans_per_hour = scans_per_hour
        self.max_concurrent_scans = (
            max_concurrent if max_concurrent is not None else max_concurrent_scans
        )
        if max_ip_entries < 1:
            raise ValueError("max_ip_entries must be positive")
        self.max_ip_entries = max_ip_entries
        self._starts: OrderedDict[str, deque[float]] = OrderedDict()
        self._active_demo: set[str] = set()
        self._active = 0
        self._lock = asyncio.Lock()

    async def reserve_scan(self, client_ip: str, is_demo: bool) -> None:
        """Reserve global and per-client capacity or raise a sanitized error."""
        now = time.monotonic()
        async with self._lock:
            self._evict_expired(now)
            starts = self._starts.get(client_ip)
            if starts is None:
                if len(self._starts) >= self.max_ip_entries:
                    raise RateLimitExceeded("limiter_capacity", "Request limiter is at capacity")
                starts = deque()
                self._starts[client_ip] = starts
            else:
                self._starts.move_to_end(client_ip)
            if len(starts) >= self.scans_per_hour:
                raise RateLimitExceeded("scan_rate_limit", "Scan limit reached; try again later")
            if is_demo and client_ip in self._active_demo:
                raise RateLimitExceeded("demo_scan_active", "A demo scan is already active")
            if self._active >= self.max_concurrent_scans:
                raise RateLimitExceeded("scan_capacity", "Scanner is at capacity; try again later")
            starts.append(now)
            self._active += 1
            if is_demo:
                self._active_demo.add(client_ip)

    async def release_scan(self, client_ip: str, is_demo: bool) -> None:
        """Release active slots after completion or cancellation."""
        async with self._lock:
            self._active = max(0, self._active - 1)
            if is_demo:
                self._active_demo.discard(client_ip)

    async def reserve(self, client_ip: str, use_demo: bool) -> None:
        """Alias used by non-HTTP consumers."""
        await self.reserve_scan(client_ip, use_demo)

    async def release(self, client_ip: str, use_demo: bool) -> None:
        """Alias used by non-HTTP consumers."""
        await self.release_scan(client_ip, use_demo)

    def _evict_expired(self, now: float) -> None:
        """Drop IP history only after its full rolling window has elapsed."""
        cutoff = now - 3600
        for ip, starts in list(self._starts.items()):
            while starts and starts[0] <= cutoff:
                starts.popleft()
            if not starts:
                self._starts.pop(ip, None)
