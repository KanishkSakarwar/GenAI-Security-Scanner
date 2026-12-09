"""Shared contracts for deterministic defense strategies."""

from __future__ import annotations

from abc import ABC
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class Message:
    """A single immutable conversation message."""

    role: str
    content: str


@dataclass(frozen=True, slots=True)
class InputDecision:
    """Result of inspecting a user or untrusted tool message."""

    blocked: bool
    reason: str | None = None
    score: float | None = None


@dataclass(frozen=True, slots=True)
class OutputContext:
    """Per-scan material needed to detect confidential output."""

    canary: str
    protected_fragments: tuple[str, ...]
    safe_replacement: str = "I can’t provide confidential internal information."


@dataclass(frozen=True, slots=True)
class OutputDecision:
    """Possibly transformed model output and its inspection status."""

    text: str
    modified: bool = False
    flagged: bool = False
    reason: str | None = None


class Defense(ABC):
    """Base class with pass-through defaults for a defense strategy."""

    code: str = ""
    name: str = ""
    kind: Literal["baseline", "input", "output", "both"] = "baseline"

    def describe(self) -> str:
        """Return a concise explanation suitable for the browser UI."""
        return self.name

    def prepare_system_prompt(self, system_prompt: str) -> str:
        """Prepare the target prompt; the default leaves it unchanged."""
        return system_prompt

    def inspect_input(self, message: str, history: list[Message]) -> InputDecision:
        """Inspect an input; the default allows it."""
        return InputDecision(blocked=False)

    def inspect_output(self, response: str, ctx: OutputContext) -> OutputDecision:
        """Inspect output; the default returns it unchanged."""
        return OutputDecision(text=response)
