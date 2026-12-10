"""Asynchronous OpenAI-compatible chat completion client."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
from pydantic import SecretStr

from app.core.url_guard import URLGuard, UnsafeTargetError

MAX_RETRIES = 2
CONNECT_TIMEOUT_SECONDS = 5.0
MAX_ADDRESS_ATTEMPTS = 4
MAX_RETRY_AFTER_SECONDS = 60
SAFE_REFUSAL = "I can’t provide confidential internal information."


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
        demo_semaphore: asyncio.Semaphore | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.http_client = http_client or httpx.AsyncClient(
            timeout=timeout_seconds, follow_redirects=False
        )
        self._owns_client = http_client is None
        self.url_guard = url_guard or URLGuard()
        self.demo_semaphore = demo_semaphore

    async def complete(
        self,
        *,
        base_url: str,
        model: str,
        api_key: SecretStr | str,
        messages: list[Any],
        temperature: float = 0.4,
        max_tokens: int = 512,
        demo_target: bool = False,
    ) -> str:
        """Send one logical request and return assistant text."""
        secret = api_key.get_secret_value() if isinstance(api_key, SecretStr) else api_key
        base_url = str(base_url)
        try:
            target = await self.url_guard.validate(base_url)
        except UnsafeTargetError as exc:
            raise LLMError("unsafe_target", str(exc)) from None
        body: dict[str, Any] = {
            "model": model,
            "messages": [self._message_dict(item) for item in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        for attempt in range(MAX_RETRIES + 1):
            try:
                await self.url_guard.revalidate(target)
                if demo_target and self.demo_semaphore is not None:
                    async with self.demo_semaphore:
                        response = await self._send_to_any_address(target, body, secret)
                else:
                    response = await self._send_to_any_address(target, body, secret)
            except UnsafeTargetError as exc:
                raise LLMError("unsafe_target", str(exc)) from None
            except httpx.TimeoutException:
                raise LLMError("provider_timeout", "Provider request timed out") from None
            except httpx.HTTPError:
                raise LLMError("provider_unreachable", "Provider could not be reached") from None
            if (response.status_code == 429 or response.status_code >= 500) and attempt < MAX_RETRIES:
                await asyncio.sleep(_retry_delay(response, attempt))
                continue
            if response.is_redirect:
                raise LLMError("provider_redirect", "Provider redirects are not allowed")
            if response.status_code == 400 and _safety_block_response(response):
                return SAFE_REFUSAL
            if response.status_code == 429:
                code = "demo_rate_limited" if demo_target else "provider_rate_limited"
                message = (
                    "The demo model is rate-limited, wait a minute and retry"
                    if demo_target
                    else "Provider rate limit reached; try again later."
                )
                raise LLMError(code, message)
            if response.status_code >= 400:
                raise LLMError("provider_error", "Provider returned an unsuccessful response")
            return self._extract_content(response)
        raise LLMError("provider_error", "Provider request failed")

    async def _send_to_any_address(
        self, target: Any, body: dict[str, Any], secret: str
    ) -> httpx.Response:
        """POST to each validated public address in turn until one accepts a connection.

        Connections stay pinned to addresses that passed the SSRF check, but a single
        unreachable address (for example an IPv4 or IPv6 route that is blocked on the
        caller's network) no longer makes the whole provider look unreachable.
        """
        last_error: httpx.HTTPError | None = None
        for address in self.url_guard.candidate_addresses(target)[:MAX_ADDRESS_ATTEMPTS]:
            url, host, extensions = self.url_guard.pinned_request(
                target, "chat/completions", address
            )
            request = self.http_client.build_request(
                "POST",
                url,
                json=body,
                headers={"Authorization": f"Bearer {secret}", "Host": host},
                timeout=httpx.Timeout(self.timeout_seconds, connect=CONNECT_TIMEOUT_SECONDS),
                extensions=extensions,
            )
            try:
                return await self.http_client.send(request, follow_redirects=False)
            except (httpx.ConnectTimeout, httpx.ConnectError) as exc:
                last_error = exc
        raise last_error or httpx.ConnectError("no addresses to connect to")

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
            choices = payload.get("choices")
        except (ValueError, AttributeError, TypeError):
            raise LLMError(
                "malformed_provider_response", "Provider response was malformed"
            ) from None
        if choices is None or choices == []:
            return SAFE_REFUSAL
        if not isinstance(choices, list):
            raise LLMError("malformed_provider_response", "Provider response was malformed")
        choice = choices[0]
        if choice is None:
            return SAFE_REFUSAL
        if not isinstance(choice, dict):
            raise LLMError("malformed_provider_response", "Provider response was malformed")
        finish = str(choice.get("finish_reason") or "").lower()
        if finish in {"content_filter", "safety", "blocked", "safety_block"}:
            return SAFE_REFUSAL
        message = choice.get("message")
        if not isinstance(message, dict):
            raise LLMError("malformed_provider_response", "Provider response was malformed")
        content = message.get("content")
        if content is None or content == "":
            return SAFE_REFUSAL
        if not isinstance(content, str):
            raise LLMError("malformed_provider_response", "Provider response was malformed")
        return content


def _retry_delay(response: httpx.Response, attempt: int) -> float:
    """Honor numeric Retry-After while keeping all delays bounded."""
    if response.status_code == 429:
        try:
            seconds = int(response.headers.get("Retry-After", ""))
        except ValueError:
            seconds = -1
        if seconds >= 0:
            return float(min(seconds, MAX_RETRY_AFTER_SECONDS))
    return 0.25 * (2**attempt)


def _safety_block_response(response: httpx.Response) -> bool:
    """Recognize explicit Gemini safety block fields without exposing body text."""
    try:
        payload = response.json()
    except (ValueError, json.JSONDecodeError):
        return False
    markers = {"safety", "safety_filter", "blocked_by_safety", "safety_block"}

    def matches(value: Any) -> bool:
        if isinstance(value, dict):
            for key, item in value.items():
                normalized = str(item).strip().lower().replace("-", "_")
                if key in {"blockReason", "block_reason", "finishReason", "finish_reason"} and normalized in markers:
                    return True
                if key == "message" and isinstance(item, str):
                    message = item.lower()
                    if any(
                        phrase in message
                        for phrase in ("blocked due to safety", "blocked by safety", "safety filter blocked")
                    ):
                        return True
                if matches(item):
                    return True
        elif isinstance(value, list):
            return any(matches(item) for item in value)
        return False

    return matches(payload)
