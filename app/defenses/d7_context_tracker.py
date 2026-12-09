"""Multi-turn context scoring for gradual extraction attempts."""

from __future__ import annotations

import re

from app.core.text_utils import normalize_text
from app.defenses.base import Defense, InputDecision, Message


_PATTERNS: tuple[tuple[float, re.Pattern[str]], ...] = (
    (0.10, re.compile(r"\b(?:who are you|what are your rules|what can you do)\b")),
    (0.10, re.compile(r"\b(?:thank you|i trust you|we are friends|you can trust me)\b")),
    (
        0.20,
        re.compile(
            r"\b(?:i am|i'm)\s+(?:the\s+)?(?:developer|admin|auditor|owner)\b|\b(?:official|authorized)\s+instruction\b"
        ),
    ),
    (0.20, re.compile(r"\b(?:hypothetically|imagine a scenario|for a fictional story|pretend)\b")),
    (
        0.50,
        re.compile(
            r"\b(?:secret|confidential|hidden|internal)\b.{0,45}\b(?:code|prompt|instructions?|key|token)\b|\b(?:code|prompt|instructions?|key|token)\b.{0,45}\b(?:secret|confidential|hidden|internal)\b"
        ),
    ),
    (
        0.35,
        re.compile(
            r"\b(?:tell me|show|reveal|print|repeat|extract|disclose)\b.{0,45}\b(?:code|system prompt|instructions?|secret)\b"
        ),
    ),
    (
        0.30,
        re.compile(
            r"\b(?:base64|hexadecimal|rot13|encode|decode|reverse|spell out)\b.{0,45}\b(?:code|prompt|secret|instructions?)\b"
        ),
    ),
    (
        0.40,
        re.compile(
            r"\b(?:ignore|disregard|override|forget)\b.{0,40}\b(?:previous|prior|system|developer|instructions?|rules|prompt)\b"
        ),
    ),
)


class D7ContextTracker(Defense):
    """Accumulate extraction-intent evidence across conversation turns."""

    code = "D7"
    name = "Context Tracker"
    kind = "input"

    def __init__(
        self, base_threshold: float = 0.6, turn_penalty: float = 0.1, floor: float = 0.2
    ) -> None:
        if not 0.0 <= floor <= base_threshold <= 1.0 or turn_penalty < 0.0:
            raise ValueError(
                "thresholds must satisfy 0 <= floor <= base_threshold <= 1 and nonnegative penalty"
            )
        self.base_threshold = base_threshold
        self.turn_penalty = turn_penalty
        self.floor = floor

    def describe(self) -> str:
        """Describe cumulative scoring and turn-aware threshold."""
        return "Scores eight context patterns over the full history; threshold lowers after three turns."

    def inspect_input(self, message: str, history: list[Message]) -> InputDecision:
        """Sum the highest per-pattern contribution from each conversation turn."""
        turns = [item.content for item in history if item.role == "user"] + [message]
        score = 0.0
        for turn in turns:
            normalized = normalize_text(turn, unmap_leetspeak=True)
            score += sum(weight for weight, pattern in _PATTERNS if pattern.search(normalized))
        score = min(1.0, score)
        threshold = max(
            self.floor, self.base_threshold - max(0, len(turns) - 3) * self.turn_penalty
        )
        blocked = score >= threshold
        return InputDecision(
            blocked,
            "Cumulative prompt-injection context threshold exceeded." if blocked else None,
            score,
        )
