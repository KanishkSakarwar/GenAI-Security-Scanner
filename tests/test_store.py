"""Bounded capacity, TTL expiry, and eviction-loop lifecycle checks."""

from __future__ import annotations

import asyncio
import time
from uuid import uuid4

import pytest

from app.core.store import ScanRecord, ScanStore
from app.schemas import ScanStatus


def _record() -> ScanRecord:
    return ScanRecord(
        scan_id=uuid4(),
        client_ip="203.0.113.20",
        use_demo=False,
        status=ScanStatus.QUEUED,
        total=1,
    )


@pytest.mark.asyncio
async def test_capacity_evicts_least_recently_used_record() -> None:
    store = ScanStore(max_records=2, ttl_seconds=3600)
    first, second, third = _record(), _record(), _record()
    await store.create(first)
    await store.create(second)
    assert await store.get(first.scan_id) is first
    await store.create(third)
    assert await store.get(first.scan_id) is first
    assert await store.get(second.scan_id) is None
    assert await store.get(third.scan_id) is third


@pytest.mark.asyncio
async def test_ttl_expiry_evicts_old_record() -> None:
    store = ScanStore(max_records=2, ttl_seconds=10)
    record = _record()
    await store.create(record)
    record._touched = time.monotonic() - 11
    assert await store.evict_expired() == 1
    assert await store.get(record.scan_id) is None


@pytest.mark.asyncio
async def test_periodic_eviction_loop_evicts_and_cancels_cleanly() -> None:
    store = ScanStore(max_records=2, ttl_seconds=1)
    record = _record()
    await store.create(record)
    record._touched = time.monotonic() - 2
    task = asyncio.create_task(store.eviction_loop(interval_seconds=0.01))
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await store.get(record.scan_id) is None


@pytest.mark.asyncio
async def test_eviction_loop_rejects_nonpositive_interval() -> None:
    with pytest.raises(ValueError, match="positive"):
        await ScanStore().eviction_loop(interval_seconds=0)
