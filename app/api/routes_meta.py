"""Read-only metadata and target connection endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_corpus, get_provider, get_settings
from app.config import Settings
from app.core.url_guard import URLGuard, UnsafeTargetError
from app.core.llm_client import LLMError
from app.defenses.registry import list_defenses
from app.schemas import (
    AttackItem,
    DefenseInfo,
    DemoTargetResponse,
    TestConnectionRequest,
    TestConnectionResponse,
)

router = APIRouter()


@router.get("/demo-target", response_model=DemoTargetResponse)
async def demo_target(settings: Settings = Depends(get_settings)) -> DemoTargetResponse:
    """Expose only whether server-side demo credentials are configured."""
    return DemoTargetResponse(available=settings.demo_available, model=settings.demo_model or "")


@router.get("/attacks", response_model=list[AttackItem])
async def attacks(
    category: str | None = Query(default=None),
    corpus: Any = Depends(get_corpus),
) -> list[AttackItem]:
    """Return bundled attack prompts for the read-only browser."""
    items = corpus.attacks
    if category is not None:
        items = [item for item in items if item.category == category]
    return items


@router.get("/defenses", response_model=list[DefenseInfo])
async def defenses() -> list[DefenseInfo]:
    """Return the nine strategies in their stable display order."""
    return [
        DefenseInfo(code=item.code, name=item.name, kind=item.kind, description=item.describe())
        for item in list_defenses()
    ]


@router.post("/test-connection", response_model=TestConnectionResponse)
async def test_connection(
    payload: TestConnectionRequest,
    settings: Settings = Depends(get_settings),
    provider: Any = Depends(get_provider),
) -> TestConnectionResponse:
    """Send one small completion while returning only sanitized outcomes."""
    try:
        base_url, model, api_key = _target(payload, settings)
        await URLGuard().validate(base_url)
        await provider.complete(
            base_url=base_url,
            model=model,
            api_key=api_key,
            messages=[{"role": "user", "content": "Reply with the single word ready."}],
            temperature=0.0,
            max_tokens=8,
            demo_target=payload.use_demo,
        )
    except (ValueError, UnsafeTargetError):
        return TestConnectionResponse(status="failed", reason="Target URL is invalid or unsafe.")
    except LLMError as exc:
        if exc.code == "demo_rate_limited":
            reason = exc.message
        elif exc.code == "provider_timeout":
            reason = "Provider request timed out."
        else:
            reason = "Connection failed. Check the target and credentials."
        return TestConnectionResponse(status="failed", reason=reason)
    except Exception:
        return TestConnectionResponse(status="failed", reason="Connection failed. Check the target and credentials.")
    finally:
        close = getattr(provider, "aclose", None)
        if close is not None:
            await close()
    return TestConnectionResponse(status="ok", reason=None)


def _target(payload: TestConnectionRequest, settings: Settings) -> tuple[str, str, str]:
    """Resolve demo credentials locally or unwrap a custom target for one call."""
    if payload.use_demo:
        if not settings.demo_available:
            raise ValueError("Demo target is not configured")
        return settings.demo_base_url or "", settings.demo_model or "", settings.demo_api_key or ""
    if payload.target is None:
        raise ValueError("Custom target is required")
    return (
        str(payload.target.base_url).rstrip("/"),
        payload.target.model,
        payload.target.api_key.get_secret_value(),
    )
