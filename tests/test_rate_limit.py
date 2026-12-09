"""Concurrency and rolling-window admission tests for ScanLimiter."""

from __future__ import annotations

import pytest

from app.core.rate_limit import RateLimitExceeded, ScanLimiter


@pytest.mark.asyncio
async def test_per_ip_hourly_limit_and_release(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr("app.core.rate_limit.time.monotonic", lambda: now[0])
    limiter = ScanLimiter(scans_per_hour=3, max_concurrent_scans=3)
    for _ in range(3):
        await limiter.reserve_scan("203.0.113.4", False)
        await limiter.release_scan("203.0.113.4", False)
    with pytest.raises(RateLimitExceeded, match="Scan limit"):
        await limiter.reserve_scan("203.0.113.4", False)
    now[0] += 3601
    await limiter.reserve_scan("203.0.113.4", False)


@pytest.mark.asyncio
async def test_global_demo_and_concurrent_limits() -> None:
    limiter = ScanLimiter(scans_per_hour=10, max_concurrent_scans=1)
    await limiter.reserve_scan("203.0.113.1", True)
    with pytest.raises(RateLimitExceeded):
        await limiter.reserve_scan("203.0.113.1", True)
    with pytest.raises(RateLimitExceeded):
        await limiter.reserve_scan("203.0.113.2", False)
    await limiter.release_scan("203.0.113.1", True)
    await limiter.reserve_scan("203.0.113.2", False)
