"""The client falls back to another validated address when one cannot be reached."""

from __future__ import annotations

import httpx
import pytest

from app.core.llm_client import LLMError, OpenAICompatibleClient
from app.core.url_guard import URLGuard

OK_BODY = {"choices": [{"message": {"content": "ready"}, "finish_reason": "stop"}]}


def _guard(monkeypatch: pytest.MonkeyPatch, answers: set[str]) -> URLGuard:
    guard = URLGuard()

    async def resolve(hostname: str, port: int) -> set[str]:
        del hostname, port
        return answers

    monkeypatch.setattr(guard, "_resolve", resolve)
    return guard


async def _complete(client: OpenAICompatibleClient) -> str:
    return await client.complete(
        base_url="https://provider.example/v1/",
        model="m",
        api_key="k",
        messages=[{"role": "user", "content": "hi"}],
        max_tokens=8,
    )


@pytest.mark.asyncio
async def test_unreachable_first_address_falls_back_to_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tried: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        tried.append(request.url.host)
        if request.url.host == "8.8.8.8":
            raise httpx.ConnectTimeout("blocked route", request=request)
        return httpx.Response(200, json=OK_BODY)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    guard = _guard(monkeypatch, {"8.8.8.8", "2001:4860:4860::8888"})
    client = OpenAICompatibleClient(http_client=http, url_guard=guard)
    assert await _complete(client) == "ready"
    assert tried[0] == "8.8.8.8" and len(tried) == 2


@pytest.mark.asyncio
async def test_all_addresses_unreachable_reports_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("blocked route", request=request)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    guard = _guard(monkeypatch, {"8.8.8.8", "1.1.1.1"})
    client = OpenAICompatibleClient(http_client=http, url_guard=guard)
    with pytest.raises(LLMError) as info:
        await _complete(client)
    assert info.value.code == "provider_timeout"
