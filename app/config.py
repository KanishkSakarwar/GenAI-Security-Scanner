"""Environment-backed application settings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _positive_int(name: str, default: int, maximum: int | None = None) -> int:
    raw = os.getenv(name)
    try:
        value = default if raw is None else int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < 1:
        raise ValueError(f"{name} must be positive")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable configuration snapshot created with the application."""

    demo_base_url: str | None = None
    demo_model: str | None = None
    demo_api_key: str | None = field(default=None, repr=False)
    max_request_bytes: int = 65_536
    max_scan_calls: int = 300
    max_concurrent_scans: int = 3
    scans_per_hour: int = 3
    max_scans: int = 50
    scan_ttl_seconds: int = 3_600
    llm_timeout_seconds: int = 30
    trust_proxy_headers: bool = True
    trusted_proxy_hops: int = 1
    port: int = 7860
    demo_max_calls_per_scan: int = 120
    demo_max_concurrency: int = 2

    @property
    def demo_available(self) -> bool:
        """Return whether every server-side demo credential exists."""
        return bool(self.demo_base_url and self.demo_model and self.demo_api_key)

    @classmethod
    def from_env(cls) -> Settings:
        """Read and validate supported environment settings."""
        return cls(
            demo_base_url=os.getenv("DEMO_BASE_URL") or None,
            demo_model=os.getenv("DEMO_MODEL") or None,
            demo_api_key=os.getenv("DEMO_API_KEY") or None,
            max_request_bytes=_positive_int("MAX_REQUEST_BYTES", 65_536),
            max_scan_calls=_positive_int("MAX_SCAN_CALLS", 300, maximum=300),
            max_concurrent_scans=_positive_int("MAX_CONCURRENT_SCANS", 3),
            scans_per_hour=_positive_int("SCANS_PER_HOUR", 3),
            max_scans=_positive_int("MAX_SCANS", 50),
            scan_ttl_seconds=_positive_int("SCAN_TTL_SECONDS", 3_600),
            llm_timeout_seconds=_positive_int("LLM_TIMEOUT_SECONDS", 30),
            trust_proxy_headers=os.getenv("TRUST_PROXY_HEADERS", "true").lower()
            in {"1", "true", "yes", "on"},
            trusted_proxy_hops=_non_negative_int("TRUSTED_PROXY_HOPS", 1),
            port=_positive_int("PORT", 7860, maximum=65_535),
            demo_max_calls_per_scan=_positive_int("DEMO_MAX_CALLS_PER_SCAN", 120),
            demo_max_concurrency=_positive_int("DEMO_MAX_CONCURRENCY", 2),
        )


def _non_negative_int(name: str, default: int) -> int:
    """Read a non-negative integer setting used for trusted proxy count."""
    raw = os.getenv(name)
    try:
        value = default if raw is None else int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < 0:
        raise ValueError(f"{name} must be zero or greater")
    return value
