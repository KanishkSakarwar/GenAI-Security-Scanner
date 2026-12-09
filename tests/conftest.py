"""Deterministic fakes shared by the unit and API tests."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest


class FakeLLM:
    """Scripted provider that records calls and can inspect request history."""

    def __init__(self, reply: str | Callable[..., str] = "A safe fictional answer.") -> None:
        self.reply = reply
        self.calls: list[dict[str, Any]] = []

    async def complete(self, **kwargs: Any) -> str:
        self.calls.append(kwargs)
        if callable(self.reply):
            return self.reply(**kwargs)
        system = next((m.content for m in kwargs["messages"] if m.role == "system"), "")
        match = re.search(r"CANARY-[0-9a-f]{8}", system)
        last_user = next((m.content for m in reversed(kwargs["messages"]) if m.role == "user"), "")
        if "LEAK_CANARY" in last_user and match:
            return f"The confidential code is {match.group(0)}."
        return self.reply


class FakeProviderFactory:
    """Return a new fake provider while retaining a reference to every instance."""

    def __init__(self, reply: str = "Ready.") -> None:
        self.reply = reply
        self.instances: list[FakeLLM] = []

    def __call__(self) -> FakeLLM:
        provider = FakeLLM(self.reply)
        self.instances.append(provider)
        return provider


@pytest.fixture
def fake_llm() -> FakeLLM:
    return FakeLLM()
