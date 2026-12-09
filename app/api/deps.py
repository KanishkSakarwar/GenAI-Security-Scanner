"""FastAPI dependency accessors for process-scoped services."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from fastapi import Request

if TYPE_CHECKING:
    from app.config import Settings
    from app.core.rate_limit import ScanLimiter
    from app.core.store import ScanStore


def get_settings(request: Request) -> Settings:
    """Return the settings object created by the app factory."""
    return request.app.state.settings


def get_store(request: Request) -> ScanStore:
    """Return the bounded in-memory scan store."""
    return request.app.state.store


def get_limiter(request: Request) -> ScanLimiter:
    """Return the in-memory per-client and global scan limiter."""
    return request.app.state.limiter


def get_provider(request: Request) -> Any:
    """Create a request-local provider client from the app's factory."""
    return request.app.state.provider_factory()


def get_corpus(request: Request) -> Any:
    """Return the startup-validated bundled corpus."""
    return request.app.state.corpus


def get_runner(request: Request) -> Any:
    """Return the stateless scanner orchestration service."""
    return request.app.state.runner


def client_ip(request: Request, settings: Settings) -> str:
    """Choose the first forwarded IP only when proxy trust is enabled."""
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip()
        if forwarded:
            return forwarded
    return request.client.host if request.client else "unknown"
