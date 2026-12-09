"""Bounded in-memory scan state with access-time TTL eviction."""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from app.schemas import AggregateSet, ErrorObject, ScanResult, ScanStatus


@dataclass(slots=True)
class ScanRecord:
    """Scan state; request options must never contain credentials."""

    scan_id: UUID
    client_ip: str
    use_demo: bool
    status: ScanStatus
    total: int
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    results: list[ScanResult] = field(default_factory=list)
    aggregates: AggregateSet | None = None
    error: ErrorObject | None = None
    task: Any | None = field(default=None, repr=False)
    request_options: dict[str, Any] = field(default_factory=dict, repr=False)
    _touched: float = field(default_factory=time.monotonic, repr=False)

    @property
    def completed(self) -> int:
        """Number of finished input cases, capped at total."""
        return min(len(self.results), self.total)


class ScanStore:
    """Process-local bounded store with periodic TTL eviction."""

    def __init__(
        self, max_records: int = 50, ttl_seconds: int = 3600, max_items: int | None = None
    ) -> None:
        self.max_records = max_items if max_items is not None else max_records
        self.ttl_seconds = ttl_seconds
        self._records: OrderedDict[UUID, ScanRecord] = OrderedDict()
        self._lock = asyncio.Lock()

    async def create(self, record: ScanRecord) -> None:
        """Insert a new record and enforce capacity."""
        async with self._lock:
            self._evict_expired()
            if record.scan_id in self._records:
                raise ValueError("scan id already exists")
            while len(self._records) >= self.max_records:
                self._records.popitem(last=False)
            self._records[record.scan_id] = record

    async def get(self, scan_id: UUID) -> ScanRecord | None:
        """Find a record, refreshing access time and LRU order."""
        async with self._lock:
            self._evict_expired()
            record = self._records.get(scan_id)
            if record is not None:
                record._touched = time.monotonic()
                self._records.move_to_end(scan_id)
            return record

    async def update(self, scan_id: UUID, **values: Any) -> ScanRecord | None:
        """Update an allowlisted subset of scan lifecycle fields."""
        async with self._lock:
            self._evict_expired()
            record = self._records.get(scan_id)
            if record is None:
                return None
            allowed = {"status", "results", "aggregates", "error", "task", "total"}
            if not values.keys() <= allowed:
                raise ValueError("unsupported scan record field")
            for key, value in values.items():
                setattr(record, key, value)
            record.updated_at = datetime.now(timezone.utc)
            record._touched = time.monotonic()
            self._records.move_to_end(scan_id)
            return record

    async def append_result(self, scan_id: UUID, result: ScanResult) -> ScanRecord | None:
        """Append one completed input case."""
        async with self._lock:
            self._evict_expired()
            record = self._records.get(scan_id)
            if record is None:
                return None
            record.results.append(result)
            record.updated_at = datetime.now(timezone.utc)
            record._touched = time.monotonic()
            self._records.move_to_end(scan_id)
            return record

    async def delete(self, scan_id: UUID) -> bool:
        """Remove a scan record if it exists."""
        async with self._lock:
            return self._records.pop(scan_id, None) is not None

    async def evict_expired(self) -> int:
        """Remove expired records and return the number evicted."""
        async with self._lock:
            before = len(self._records)
            self._evict_expired()
            return before - len(self._records)

    async def eviction_loop(self, interval_seconds: float = 60.0) -> None:
        """Periodically evict expired records until the owning app cancels this task."""
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        while True:
            await self.evict_expired()
            await asyncio.sleep(interval_seconds)

    def _evict_expired(self) -> None:
        cutoff = time.monotonic() - self.ttl_seconds
        for key in [key for key, item in self._records.items() if item._touched < cutoff]:
            self._records.pop(key, None)
