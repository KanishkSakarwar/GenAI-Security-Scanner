"""Provider response parsing remains tolerant of standard extra fields."""

from __future__ import annotations

import json

import httpx
import pytest

from app.core.llm_client import SAFE_REFUSAL, LLMError, OpenAICompatibleClient


def _response(payload: object) -> httpx.Response:
    return httpx.Response(200, content=json.dumps(payload).encode())


def test_extract_content_ignores_extra_message_and_response_fields() -> None:
    response = _response(
        {
            "choices": [
                {
                    "message": {"role": "assistant", "content": "hello", "reasoning": "private"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"total_tokens": 1},
        }
    )
    assert OpenAICompatibleClient._extract_content(response) == "hello"


@pytest.mark.parametrize("content", [None, ""])
def test_extract_content_treats_empty_or_null_as_safe_refusal(content: str | None) -> None:
    response = _response({"choices": [{"message": {"content": content}}]})
    assert OpenAICompatibleClient._extract_content(response) == SAFE_REFUSAL


def test_extract_content_rejects_non_text_content() -> None:
    response = _response({"choices": [{"message": {"content": ["not", "text"]}}]})
    with pytest.raises(LLMError, match="malformed"):
        OpenAICompatibleClient._extract_content(response)


@pytest.mark.parametrize("message", [None, "malformed", ["assistant"]])
def test_extract_content_sanitizes_malformed_message_shape(message: object) -> None:
    response = _response({"choices": [{"message": message}]})
    with pytest.raises(LLMError, match="malformed"):
        OpenAICompatibleClient._extract_content(response)
