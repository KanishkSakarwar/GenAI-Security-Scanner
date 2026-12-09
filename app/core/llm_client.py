"""Asynchronous OpenAI-compatible chat completion client."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from pydantic import SecretStr

from app.core.url_guard import URLGuard, UnsafeTargetError

MAX_RETRIES = 2


class LLMError(RuntimeError):
    """Sanitized provider error with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class OpenAICompatibleClient:
    """Call `/chat/completions` without exposing provider error bodies."""

    def __init__(
        self,
        timeout_seconds: float = 30.0,
        http_client: httpx.AsyncClient | None = None,
        url_guard: URLGuard | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.http_client = http_client or httpx.AsyncClient(
            timeout=timeout_seconds, follow_redirects=False
        )
        self._owns_client = http_client is None
        self.url_guard = url_guard or URLGuard()

    async def complete(
        self,
        *,
        base_url: str,
        model: str,
        api_key: SecretStr | str,
        messages: list[Any],
        temperature: float = 0.4,
        max_tokens: int = 512,
    ) -> str:
        """Send one logical request and return assistant text."""
        secret = api_key.get_secret_value() if isinstance(api_key, SecretStr) else api_key
        base_url = str(base_url)
        try:
            target = await self.url_guard.validate(base_url)
        except UnsafeTargetError as exc:
            raise LLMError("unsafe_target", str(exc)) from None
        url, host, extensions = self.url_guard.pinned_request(target, "chat/completions")
        body: dict[str, Any] = {
            "model": model,
            "messages": [self._message_dict(item) for item in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        for attempt in range(MAX_RETRIES + 1):
            try:
                await self.url_guard.revalidate(target)
                request = self.http_client.build_request(
                    "POST",
                    url,
                    json=body,
                    headers={"Authorization": f"Bearer {secret}", "Host": host},
                    timeout=self.timeout_seconds,
                    extensions=extensions,
                )
                response = await self.http_client.send(request, follow_redirects=False)
            except UnsafeTargetError as exc:
                raise LLMError("unsafe_target", str(exc)) from None
            except httpx.TimeoutException:
                raise LLMError("provider_timeout", "Provider request timed out") from None
            except httpx.HTTPError:
                raise LLMError("provider_unreachable", "Provider could not be reached") from None
            if (
                response.status_code == 429 or response.status_code >= 500
            ) and attempt < MAX_RETRIES:
                await asyncio.sleep(0.25 * (2**attempt))
                continue
            if response.is_redirect:
                raise LLMError("provider_redirect", "Provider redirects are not allowed")
            if response.status_code >= 400:
                raise LLMError("provider_error", "Provider returned an unsuccessful response")
            return self._extract_content(response)
        raise LLMError("provider_error", "Provider request failed")

    async def aclose(self) -> None:
        """Close the HTTP client when this instance created it."""
        if self._owns_client:
            await self.http_client.aclose()

    @staticmethod
    def _message_dict(message: Any) -> dict[str, str]:
        """Serialize the scanner's Message dataclass or a role/content mapping."""
        if isinstance(message, dict):
            return {"role": str(message["role"]), "content": str(message["content"])}
        return {"role": str(message.role), "content": str(message.content)}

    @staticmethod
    def _extract_content(response: httpx.Response) -> str:
        try:
            payload = response.json()
            message = payload["choices"][0]["message"]
            if not isinstance(message, dict):
                raise TypeError
            content = message.get("content")
        except (ValueError, KeyError, IndexError, TypeError):
            raise LLMError(
                "malformed_provider_response", "Provider response was malformed"
            ) from None
        if content is None:
            return ""
        if not isinstance(content, str):
            raise LLMError("malformed_provider_response", "Provider response was malformed")
        return content
